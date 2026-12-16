# VPN Deploy Toolkit

Set up an Xray VPN on Ubuntu and recover it if you lose a server. The scripts prepare a clean host, create VPN client profiles, check the running services and back up the configuration with encryption. Run the administration commands on the server you want to manage.

## Architecture

- **Standalone:** Xray runs on a single server. Client traffic goes directly to the internet. You can also use this server as a relay for a Gateway.
- **Gateway:** Xray and Mosdns run under systemd in a shared network namespace. By default, traffic to `ru` and `xn--p1ai` domains goes out through the Gateway itself. Other traffic goes through a Standalone relay using a dedicated client profile. Mosdns handles client DNS over TCP and UDP port 53. The supervisor applies an egress guard for Mosdns.

Both roles use VLESS with XHTTP and REALITY. For a Gateway setup, use two separate servers. Install Standalone first; you'll need its relay profile when setting up Gateway.

## Requirements

- One clean Ubuntu 24.04 or 26.04 LTS server (`amd64`) per role, with systemd, Python 3.10+, Git and initial root console access. You'll need an IPv4 address assigned to the host and a free TCP port (443 by default).
- Rootful Docker Engine with Compose, without user namespace remapping. Bootstrap installs Docker and the required host packages, applies updates and configures journald and unattended upgrades. Use a dedicated host without an existing VPN deployment or containers.
- Access to the Ubuntu and Docker package repositories, upstream source repositories and image registries. Bootstrap pulls the pinned Xray image. On Gateway, it builds the pinned Mosdns fork if the accepted local image is missing. Leave at least 3 GiB free for the build, which verifies the binary SHA-256 and image ID.
- GnuPG and a working pinentry on the server for encrypted backups and recovery. Your external VPN client must support XHTTP/REALITY.

## Clean-host deployment playbook

Execute in order. Use a dedicated clean Ubuntu host; run Standalone before Gateway. Stop at every failed command, missing READY or failed external check. Do not improvise around a failed check. The commands below use a non-sudo administrator with elevation through su; all server administration commands run as root. Keep an independent provider console available. A clean-host acceptance of the new SSH/firewall helpers is still required.

Set these values separately for each node: ADMIN (administrator name), SSH_PORT (new TCP SSH port), BIND_IPV4 (local public IPv4), VPN_PORT (published TCP port), ROLE (standalone or gateway), REV (trusted full commit SHA). The examples use documentation addresses only. On a relay-only host also restrict VPN ingress at the provider firewall to the Gateway's source IPv4; the host helper allows direct clients too.

### 1. Reinstall OS
Provider panel: reinstall Ubuntu 24.04 or 26.04 LTS amd64. Confirm independent console access and that the assigned address is unchanged. Stop if the host is not clean.

### 2. Verify host fingerprint and initial access
Provider console, root:
```sh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
ip -4 address
passwd -S root
```
Compare the fingerprint before accepting the new key on the administrator workstation. Remove a stale known_hosts entry only after checking the provider console fingerprint. If root has no password, set it interactively with passwd root for su. Keep the console open. Allow the old and new SSH ports at the provider firewall before changing SSH.

### 3. Obtain toolkit
Provider console, root. Set REV to the full trusted commit SHA supplied by the operator, not a moving branch.
```sh
apt-get update && apt-get install -y git ca-certificates python3
umask 077
git clone --no-checkout https://github.com/arthurkazaryants/vpn-deploy.git /opt/vpn-deploy
cd /opt/vpn-deploy
git checkout --detach "$REV"
git rev-parse HEAD
```
Require exact SHA match. Keep the checkout root-owned. Do not put keys or profiles in Git. For the following commands set the node's variables in each new root shell.

### 4. Create administrator and stage SSH
Workstation: derive the public key with ssh-keygen -y -f PRIVATE_KEY (never transfer the private key). Provider console, root: save exactly the public key line with cat > /root/admin.pub, then Ctrl-D. Run:
```sh
cd /opt/vpn-deploy
bash tools/vpn-ssh prepare "$ADMIN" "$SSH_PORT" /root/admin.pub
```
Expect READY. The old port is retained during staging. If any step fails, keep console access and inspect the reported error; do not repeat user creation blindly.

### 5. Confirm new access, then harden SSH
Workstation: open a separate key-authenticated connection on the new port using ssh -p SSH_PORT -i PRIVATE_KEY ADMIN@BIND_IPV4. Execute id and su -, then id -u (must be 0); confirm the administrator is not in sudo or docker. Only then, provider console, root:
```sh
cd /opt/vpn-deploy
bash tools/vpn-ssh commit "$ADMIN" "$SSH_PORT"
```
Retest independent new-port login and su; verify direct root/password login refused and old port closed if changed. If access fails, use provider console: remove /etc/ssh/sshd_config.d/00-vpn-admin.conf, run sshd -t, systemctl daemon-reload, then restart ssh.socket and try-restart ssh.service if socket activation is active, otherwise restart ssh.service. Recheck provider firewall. Do not continue until new access works. Close old SSH ingress in the provider firewall.

### 6. Prepare host firewall
Root on the node:
```sh
cd /opt/vpn-deploy
bash tools/vpn-firewall host "$SSH_PORT" "$BIND_IPV4" "$VPN_PORT"
```
Expect READY, UFW active, incoming/routed deny, outgoing allow. Retest SSH from a second session. If locked out, use the independent console and inspect UFW; do not proceed.

### 7. Install dependencies and prepare Docker firewall
Root on the node:
```sh
cd /opt/vpn-deploy
bash tools/vpn-bootstrap --role "$ROLE" --bind-address "$BIND_IPV4" --port "$VPN_PORT" &&
bash tools/vpn-firewall docker "$SSH_PORT" "$BIND_IPV4" "$VPN_PORT"
```
Expect host dependencies ready and READY from firewall. Bootstrap installs OS updates, Docker, journald, unattended upgrades, swap as needed and pinned images. The Docker firewall helper is intentionally separate because it needs Docker running, and must finish before any VPN container is published. The helper is for clean hosts with the default Docker iptables backend. Existing unrelated UFW rules are not supported by this playbook. Do not expose VPN before firewall checks.

### 8. Confirm image preparation and reboot if required
Bootstrap already obtains and verifies the pinned images; do not pull new versions manually. If /var/run/reboot-required exists, reboot from the console (systemctl reboot). Reconnect on the new SSH port, verify su, then rerun step 7 before install. If bootstrap does not request reboot, still verify the firewall survives UFW reload and Docker restart on the clean host:
```sh
ufw reload && systemctl restart docker &&
bash /opt/vpn-deploy/tools/vpn-firewall check "$SSH_PORT" "$BIND_IPV4" "$VPN_PORT"
```
Stop on any failure. No automatic reboot.

### 9. Verify readiness
Root:
```sh
cd /opt/vpn-deploy
test ! -e /var/run/reboot-required &&
bash tools/vpn-firewall check "$SSH_PORT" "$BIND_IPV4" "$VPN_PORT" &&
python3 tools/vpn-deploy check --role "$ROLE" --bind-address "$BIND_IPV4" --port "$VPN_PORT"
```
Require both READY messages. From outside, check that only the intended SSH port is reachable before installation. Check provider firewall separately.

### 10. Install VPN
Standalone first. Run as root:
```sh
cd /opt/vpn-deploy
bash tools/vpn-firewall check "$SSH_PORT" "$BIND_IPV4" "$VPN_PORT" &&
python3 tools/vpn-deploy install --role standalone --bind-address "$BIND_IPV4" --port "$VPN_PORT" && vpn-check
```
Require success; open the intended VPN TCP port at the provider firewall. Import the owner profile locally (vpn-user show owner) and test direct access. Create a dedicated relay profile with vpn-user add relay. Both commands print private URIs; do not send them to chat or Git.

On Gateway only, transfer the relay URI privately using the owner's terminal sessions: root runs install -d -m 0700 /root/vpn-private, then (umask 077; cat > /root/vpn-private/relay-uri.txt); paste just the URI and Ctrl-D. Check stat permissions without printing the URI. Then run:
```sh
cd /opt/vpn-deploy
bash tools/vpn-firewall check "$SSH_PORT" "$BIND_IPV4" "$VPN_PORT" &&
python3 tools/vpn-deploy install --role gateway --bind-address "$BIND_IPV4" --port "$VPN_PORT" --relay-uri-file /root/vpn-private/relay-uri.txt && vpn-check
```
Require success before opening intended VPN ingress at provider firewall. For NAT or hostname use --client-host as documented by install --help; the bind address must be local. Do not rerun install on an existing layout.

### 11. Acceptance
On each node run vpn-check and vpn-user list as root. Test owner profile from an external client. Standalone must egress through its own address; Gateway must egress directly for required RU suffixes and via Standalone for other domains; check DNS for both policy paths and client access. Verify only intended externally reachable ports and an independent administrative connection. On failure stop and diagnose the changed component; do not repeat unrelated audits or rebuild accepted images.

### 12. Encrypted backup and independent storage
Follow the Backup, restore and rollback section below as root on each node. Copy encrypted backups to independent protected storage, keep passphrase separately, verify encrypted copies can be decrypted without exposing plaintext, and record node role, endpoint and trusted checkout SHA. No old experimental state is needed for new deployments.

## Manage users and domains

```sh
vpn-user list
vpn-user add laptop
vpn-user show laptop
vpn-user revoke laptop
```

`add` and `show` print private client profiles. `revoke` updates the configuration on disk and the running user list. If the runtime update fails after the disk write, perform a controlled restart and check the user list and external access. The revocation tests cover new connections; terminating existing sessions may require a restart.

On Gateway, adding a domain exception sends that domain and its subdomains directly through Gateway. Changing the list briefly restarts the guarded pair of containers. Keep the required `ru` and `xn--p1ai` suffixes in the list.

```sh
vpn-domain list
vpn-domain add example.com
vpn-domain remove example.com
```

## Health check

Run `vpn-check` after installation, an upgrade, a reboot or a configuration change. It checks the local service and containers, image pins, mounts, runtime hardening and client names. On Gateway it also checks the shared network namespace and DNS guard, then runs local DNS probes.

A local health check does not verify the entire network path. Test reachability, routing and authentication from an external client. Use systemd to manage the Gateway pair: starting either container directly skips the supervisor's startup sequence.

## Backup, restore and rollback

On each server, create a root-owned backup directory outside the checkout and the VPN installation:

```sh
install -d -m 0700 /root/vpn-backups
python3 tools/vpn-deploy backup /root/vpn-backups/node.gpg
```

Enter the encryption passphrase through pinentry. The backup contains the persistent configuration, local identity and client template. On Gateway it also contains the domain rules and relay profile. Use a new filename for each backup. Keep a protected copy on a different host or storage service and store the passphrase separately.

To recover a server, perform steps 1–9 on a clean host for the saved role and published port, then restore instead of installing. Restore an authenticated backup:

```sh
python3 tools/vpn-deploy restore /root/vpn-backups/node.gpg \
  --bind-address LOCAL_IPV4 --confirm-restore
```

Run the step 9 readiness check before restore. Restore brings back the client list as it was when you made the backup. Reapply later changes and revocations, then check the service and external clients before reopening access. If the public IPv4 or hostname has changed, use `--client-host` to update the saved endpoint. Update existing client profiles and any dependent Gateway relay configuration as needed.

If you only need to undo a change to the Gateway's domain rules, use a compatible Gateway snapshot:

```sh
python3 tools/vpn-deploy rollback /root/vpn-backups/node.gpg --confirm-rollback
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
