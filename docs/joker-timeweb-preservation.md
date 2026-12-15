# Timeweb incident — preservation and migration gates
Support ticket 13151001, response dated 2026-12-09: internal SSH succeeds; external connectivity fails; support suspects upstream filtering and states that public VPN services are prohibited by platform rules. This does not independently establish a particular blocking authority or the status of both addresses.
## Preserve first
Do not buy replacement addresses on the same platform. Ask support to confirm export options and retention. In the authorized server web console, gather only service metadata:
```sh
docker ps -a --format '{{.Names}} {{.Status}}'
docker inspect --format '{{range .Mounts}}{{println .Type .Source .Destination}}{{end}}' amnezia-xray
df -h /
```
Review metadata locally. Do not send configurations, environment variables, private keys or subscriber records to support chats or GitHub. Inventory the actual activation database separately; Docker mounts alone do not establish its location. Take consistent encrypted backups with independently held recovery keys before terminating any service. Verify recovery in isolation.
## Deployment gate
Obtain explicit provider permission for the planned public VPN use, review applicable law and privacy obligations, and approve recurring cost before provisioning. Use test credentials and staged recovery, preserve revocations, and verify service and routing on a test device before a production rollout. No server has been provisioned and no production data exported by this change.
