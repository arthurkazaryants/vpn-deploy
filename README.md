# VPN Deploy Toolkit

Deploy and recover a personal Xray VPN on Ubuntu. The toolkit bootstraps clean hosts, generates client identities, checks the running services, and encrypts configuration backups. Run administration commands on the node they manage.

## Architecture

- **Standalone** runs Xray on one host and sends client traffic directly to the internet. A Standalone node can also serve as the relay for a Gateway.
- **Gateway** runs Xray and Mosdns together under systemd. By default, `ru` and `xn--p1ai` domains use the direct route. Other traffic uses a dedicated Standalone relay profile. Mosdns handles client TCP/UDP DNS on port 53. The Gateway starts the pair with a shared network namespace and an egress guard for Mosdns.

Both roles use VLESS with XHTTP and REALITY. Install Standalone first so its relay profile is available when installing Gateway. Run both roles on separate hosts when deploying a Gateway.

## Requirements

- A clean Ubuntu 24.04 or 26.04 LTS host per role, on `amd64`, with systemd, Python 3.10+, Git, and sudo access. Use an IPv4 address assigned to the host and a free TCP port. The default port is 443.
- Local rootful Docker Engine with Compose, without user namespace remapping. Bootstrap installs Docker and the host dependencies, installs updates, and configures journald and unattended upgrades. Run it on a dedicated host with no existing VPN deployment or containers.
- Access to Ubuntu and Docker package repositories and the upstream source and image registries. Bootstrap pulls the pinned Xray image. Gateway builds the pinned Mosdns fork if its accepted local image is missing. Allow at least 3 GiB free for the build. The build checks the resulting binary SHA-256 and image ID.
- GnuPG and a working pinentry on the server for encrypted backup and recovery. An external client must support XHTTP/REALITY.

## Prepare SSH and the firewall

1. Verify the host's SSH key fingerprint through the provider console before accepting it. Use a named sudo administrator with key-based login. Check that login and sudo work in a second session while the original session stays open. Disable password and direct root SSH login once key-based access works. Keep provider console access available.
2. At the provider firewall, allow SSH from trusted administrator addresses. Allow the selected VPN TCP port only from intended sources. On Standalone, include the Gateway's egress IPv4 if it will act as a relay. A relay-only Standalone can limit VPN ingress to its Gateway. Keep management, SOCKS and DNS listeners private.
3. Apply equivalent host ingress policy. With Docker and the iptables backend, published ports can bypass UFW's normal input rules. Use the `DOCKER-USER` chain for the forwarded VPN port and preserve established connections. Docker has already applied DNAT at this point, so match the original destination when filtering by the published address and port. Keep Docker's own rules enabled. Save the host policy across reboots and test from both an allowed and a denied external source. See [Docker packet filtering](https://docs.docker.com/engine/network/packet-filtering-firewalls/) and [Docker's iptables rules](https://docs.docker.com/engine/network/firewall-iptables/).
4. Repeat the SSH and firewall checks after any reboot requested by bootstrap. Bootstrap does not configure SSH or the firewall, and it does not reboot the host.

## Install Standalone, then Gateway

On each host, use a trusted checkout of this repository. In the examples, replace `LOCAL_IPV4` with the local bind address and keep `--port` consistent between bootstrap and install if using a port other than 443. When clients connect through NAT or a DNS name, pass `--client-host` with the public hostname or IPv4 address to `install`. The bind address stays local to the host.

### 1. Standalone

```sh
sudo bash tools/vpn-bootstrap --role standalone --bind-address LOCAL_IPV4
sudo python3 tools/vpn-deploy install --role standalone --bind-address LOCAL_IPV4
sudo vpn-check
```

If bootstrap calls for a reboot, complete it and rerun bootstrap before `install`. Installation generates a fresh identity and an initial client named `owner`. Run `sudo vpn-user show owner` on the node and import the resulting URI into an external client. Verify traffic from that client before preparing Gateway.

For Gateway, create a separate relay identity on Standalone with `sudo vpn-user add relay`. That command prints a credential-bearing URI. Transfer it securely to the Gateway and store only the URI in a file owned by root with mode `0600`, outside the checkout. The next example uses `/root/vpn-private/relay-uri.txt`. Keep profiles and backups out of Git, shell history, and shared logs.

### 2. Gateway

```sh
sudo bash tools/vpn-bootstrap --role gateway --bind-address LOCAL_IPV4
sudo python3 tools/vpn-deploy install --role gateway --bind-address LOCAL_IPV4 \
  --relay-uri-file /root/vpn-private/relay-uri.txt
sudo vpn-check
```

Get the Gateway client profile with `sudo vpn-user show owner` on Gateway. From an external client, confirm connectivity, the expected direct and relayed egress, and both DNS policy paths. `vpn-deploy check` can also run preflight separately on a clean host. Use the same role, bind address and port as `install`.

## Manage users and domains

```sh
sudo vpn-user list
sudo vpn-user add laptop
sudo vpn-user show laptop
sudo vpn-user revoke laptop
```

`add` and `show` print private client profiles. `revoke` updates disk and the runtime user list. If a runtime update fails after writing disk, perform a controlled restart and verify the user list and external access. Revocation checks cover new connections. Existing sessions may require a restart to terminate.

On Gateway, a domain exception sends that domain and its subdomains directly. A change briefly restarts the guarded pair. The built-in `ru` and `xn--p1ai` suffixes are required.

```sh
sudo vpn-domain list
sudo vpn-domain add example.com
sudo vpn-domain remove example.com
```

## Health check

Run `sudo vpn-check` after installation, upgrades, a reboot, or a configuration change. It checks the local service and container state, pins, mounts, hardening and runtime client names. On Gateway it also checks the shared namespace, DNS guard and local DNS probes. Confirm reachability, routing and client authentication separately from an external client. Manage the Gateway pair through systemd. Starting the individual containers directly bypasses the supervisor's startup sequence.

## Backup, restore and rollback

On each node, create a root-owned backup directory outside the checkout and the VPN installation, then run:

```sh
sudo install -d -m 0700 /root/vpn-backups
sudo python3 tools/vpn-deploy backup /root/vpn-backups/node.gpg
```

Use pinentry to enter the encryption passphrase. The backup contains the persistent configuration, local identity and client template. A Gateway backup includes its domain rules and relay profile. Store a protected copy off the host and keep the passphrase separately. Use a new filename for each backup.

For recovery, bootstrap a clean host for the backed-up role. Use the published port recorded in the backup when bootstrapping. Restore an authenticated backup and verify the service and external clients before reopening access:

```sh
sudo python3 tools/vpn-deploy restore /root/vpn-backups/node.gpg \
  --bind-address LOCAL_IPV4 --confirm-restore
```

Restore reinstates the saved client list. Reapply changes and revocations made after the backup before reopening access. Use `--client-host` to update the saved public hostname or IPv4 when it changes, then update existing client profiles and the dependent Gateway relay configuration as needed.

To restore **only** the domain policy on an installed Gateway, use a compatible Gateway snapshot:

```sh
sudo python3 tools/vpn-deploy rollback /root/vpn-backups/node.gpg --confirm-rollback
```

Domain rollback retains current clients, keys and relay settings. It checks the inbound configuration before applying the saved domain policy.

## Limits and verification

- Use clean hosts for installation and restore. Migration of existing deployments and rotation of a running Gateway's relay are manual operations. The tested client and relay format is XHTTP/REALITY.
- Host ingress is IPv4. Gateway DNS coverage applies to client TCP/UDP port 53. Applications using encrypted DNS and relay-host resolver traffic can take separate paths.
- Domain rules are updated under a lock. If a host crash interrupts the two-file policy update, the supervisor refuses a mismatched policy. Reconcile the files over an independent management path before restarting.
- The accepted baseline exercised fresh setup for both roles, separate Gateway and Standalone nodes, external client traffic and revocation, reboots, relay outage and recovery, authenticated backups, clean-OS Standalone restore, and Gateway restore on a cleaned host. Gateway restore on a freshly installed OS was deferred.

Run the offline regression suite with Python and GnuPG installed:

```sh
python3 -B -m unittest discover -s tests -v
```

The optional runtime regression scripts in `poc/mosdns/` are for an isolated Linux test host with a local Xray fixture, the pinned Mosdns image, and a separate copy of the test files. The failover probe uses the IPv4 address and port of the single `nl-relay` VLESS endpoint in the local `relay-poc.json`. Use an IPv4 literal for this probe because its namespace rules use IPv4 iptables. Keep that fixture and its credentials outside Git.

## License and upstream components

See [LICENSE](LICENSE) for the toolkit source. Docker, GnuPG and the pinned components are obtained from their own sources. [Xray-core](https://github.com/XTLS/Xray-core/blob/main/LICENSE) uses MPL-2.0. The pinned [Mosdns fork](https://github.com/arthurkazaryants/mosdns) uses GPL-3.0. Their binaries and images are fetched or built separately. Their respective licenses apply to those components.
