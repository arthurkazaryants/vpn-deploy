# VPN Deploy Toolkit

Set up an Xray VPN on Ubuntu and recover it if you lose a server. The scripts prepare a clean host, create VPN client profiles, check the running services and back up the configuration with encryption. Run the administration commands on the server you want to manage.

## Architecture

- **Standalone:** Xray runs on a single server. Client traffic goes directly to the internet. You can also use this server as a relay for a Gateway.
- **Gateway:** Xray and Mosdns run under systemd in a shared network namespace. By default, traffic to `ru` and `xn--p1ai` domains goes out through the Gateway itself. Other traffic goes through a Standalone relay using a dedicated client profile. Mosdns handles client DNS over TCP and UDP port 53. The supervisor applies an egress guard for Mosdns.

Both roles use VLESS with XHTTP and REALITY. For a Gateway setup, use two separate servers. Install Standalone first; you'll need its relay profile when setting up Gateway.

## Requirements

- One clean Ubuntu 24.04 or 26.04 LTS server (`amd64`) per role, with systemd, Python 3.10+, Git and sudo access. You'll need an IPv4 address assigned to the host and a free TCP port (443 by default).
- Rootful Docker Engine with Compose, without user namespace remapping. Bootstrap installs Docker and the required host packages, applies updates and configures journald and unattended upgrades. Use a dedicated host without an existing VPN deployment or containers.
- Access to the Ubuntu and Docker package repositories, upstream source repositories and image registries. Bootstrap pulls the pinned Xray image. On Gateway, it builds the pinned Mosdns fork if the accepted local image is missing. Leave at least 3 GiB free for the build, which verifies the binary SHA-256 and image ID.
- GnuPG and a working pinentry on the server for encrypted backups and recovery. Your external VPN client must support XHTTP/REALITY.

## Prepare SSH and the firewall

1. Check the server's SSH host key fingerprint against the provider console before accepting it. Set up a named administrator with sudo and SSH key authentication. Keep your first session open while you test login and sudo in a second one. Once key-based access works, disable password authentication and direct root SSH login. Make sure you can still reach the provider console.
2. At the provider firewall, allow SSH from trusted administrator addresses. Allow connections to the chosen VPN TCP port only from intended sources. If Standalone acts as a relay, include the Gateway's egress IPv4. A relay-only server needs VPN ingress from its Gateway only. Keep management, SOCKS and DNS listeners private.
3. Apply the equivalent ingress rules on the host. Docker's published ports can bypass UFW's normal input rules when Docker uses the iptables backend. Filter the forwarded VPN port in `DOCKER-USER` and allow established connections. Docker has already applied DNAT by the time packets reach this chain, so match the original destination if you filter by the published address and port. Keep Docker's own rules enabled. Make the rules persistent and test access from both an allowed and a denied external source. See [Docker packet filtering](https://docs.docker.com/engine/network/packet-filtering-firewalls/) and [Docker's iptables rules](https://docs.docker.com/engine/network/firewall-iptables/).
4. If bootstrap requests a reboot, check SSH and the firewall again afterwards. Bootstrap leaves SSH and firewall configuration to you and never reboots the host itself.

## Installation

Use a trusted checkout of this repository on each server. In the commands below, replace `LOCAL_IPV4` with the local bind address. If you use a port other than 443, pass the same `--port` to bootstrap and install. If clients connect through NAT or a DNS name, pass the public IPv4 address or hostname to `install` with `--client-host`. The bind address must still be local to the server.

### 1. Standalone

```sh
sudo bash tools/vpn-bootstrap --role standalone --bind-address LOCAL_IPV4
sudo python3 tools/vpn-deploy install --role standalone --bind-address LOCAL_IPV4
sudo vpn-check
```

If bootstrap asks you to reboot, do so and run it again before `install`. The installer creates a new identity and an initial client named `owner`. Run `sudo vpn-user show owner` on the server and import the URI into an external VPN client. Check that traffic passes through Standalone before setting up Gateway.

If you plan to add a Gateway, create a separate relay identity on Standalone with `sudo vpn-user add relay`. The command prints a URI containing credentials. Transfer it securely to the Gateway and save just the URI in a root-owned file with mode `0600`, outside the checkout. The example below uses `/root/vpn-private/relay-uri.txt`. Keep profiles and backups out of Git, shell history and shared logs.

### 2. Gateway

```sh
sudo bash tools/vpn-bootstrap --role gateway --bind-address LOCAL_IPV4
sudo python3 tools/vpn-deploy install --role gateway --bind-address LOCAL_IPV4 \
  --relay-uri-file /root/vpn-private/relay-uri.txt
sudo vpn-check
```

Run `sudo vpn-user show owner` on Gateway to get its client profile. Connect from an external client and check that direct and relayed traffic leave through the expected servers. Test both DNS policy paths as well.

If you want to run preflight on a clean host before installing, use `vpn-deploy check` with the same role, bind address and port as `install`.

## Manage users and domains

```sh
sudo vpn-user list
sudo vpn-user add laptop
sudo vpn-user show laptop
sudo vpn-user revoke laptop
```

`add` and `show` print private client profiles. `revoke` updates the configuration on disk and the running user list. If the runtime update fails after the disk write, perform a controlled restart and check the user list and external access. The revocation tests cover new connections; terminating existing sessions may require a restart.

On Gateway, adding a domain exception sends that domain and its subdomains directly through Gateway. Changing the list briefly restarts the guarded pair of containers. Keep the required `ru` and `xn--p1ai` suffixes in the list.

```sh
sudo vpn-domain list
sudo vpn-domain add example.com
sudo vpn-domain remove example.com
```

## Health check

Run `sudo vpn-check` after installation, an upgrade, a reboot or a configuration change. It checks the local service and containers, image pins, mounts, runtime hardening and client names. On Gateway it also checks the shared network namespace and DNS guard, then runs local DNS probes.

A local health check does not verify the entire network path. Test reachability, routing and authentication from an external client. Use systemd to manage the Gateway pair: starting either container directly skips the supervisor's startup sequence.

## Backup, restore and rollback

On each server, create a root-owned backup directory outside the checkout and the VPN installation:

```sh
sudo install -d -m 0700 /root/vpn-backups
sudo python3 tools/vpn-deploy backup /root/vpn-backups/node.gpg
```

Enter the encryption passphrase through pinentry. The backup contains the persistent configuration, local identity and client template. On Gateway it also contains the domain rules and relay profile. Use a new filename for each backup. Keep a protected copy on a different host or storage service and store the passphrase separately.

To recover a server, bootstrap a clean host for the role recorded in the backup, using the saved published port. Restore an authenticated backup:

```sh
sudo python3 tools/vpn-deploy restore /root/vpn-backups/node.gpg \
  --bind-address LOCAL_IPV4 --confirm-restore
```

Restore brings back the client list as it was when you made the backup. Reapply later changes and revocations, then check the service and external clients before reopening access. If the public IPv4 or hostname has changed, use `--client-host` to update the saved endpoint. Update existing client profiles and any dependent Gateway relay configuration as needed.

If you only need to undo a change to the Gateway's domain rules, use a compatible Gateway snapshot:

```sh
sudo python3 tools/vpn-deploy rollback /root/vpn-backups/node.gpg --confirm-rollback
```

Domain rollback checks the inbound configuration and applies the saved domain policy. It leaves the current clients, keys and relay settings alone.

## Limitations

- Installation and restore require a clean host. Migrating an existing deployment or changing the relay on a running Gateway requires manual work. The tested client and relay format is XHTTP/REALITY.
- Host ingress uses IPv4. Gateway DNS handling covers client queries on TCP and UDP port 53. Applications that use encrypted DNS and DNS queries from the relay host itself can follow separate paths.
- Domain updates run under a lock. A host crash can interrupt an update between writes to the two policy files. If the files disagree, the supervisor refuses the mismatched policy. Reconcile them through an independent management path before restarting.

## Testing

The accepted baseline covered fresh installations of both roles, Gateway and Standalone on separate hosts, external client traffic and revocation, reboots, relay failure and recovery, and authenticated backups. The restore tests covered Standalone on a clean OS and Gateway on a cleaned host. We did not test Gateway recovery on a freshly installed OS.

With Python and GnuPG installed, run the offline regression suite:

```sh
python3 -B -m unittest discover -s tests -v
```

The optional runtime scripts in `poc/mosdns/` need an isolated Linux test host, a local Xray fixture, the pinned Mosdns image and a separate copy of the test files. The failover probe reads the IPv4 address and port of the single `nl-relay` VLESS endpoint in the local `relay-poc.json`. Use a literal IPv4 address because the probe's namespace rules use IPv4 iptables. Keep the fixture and its credentials outside Git.

## License and upstream components

The toolkit source is covered by [LICENSE](LICENSE). Docker, GnuPG and the pinned components come from their own sources. [Xray-core](https://github.com/XTLS/Xray-core/blob/main/LICENSE) uses MPL-2.0; the pinned [Mosdns fork](https://github.com/arthurkazaryants/mosdns) uses GPL-3.0. The toolkit fetches or builds their binaries and images separately, and their own licenses apply.
