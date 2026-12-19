# End-to-end tests

`e2e/run.py` checks SBOMinator against real services: Keycloak (OIDC sign-in, roles from groups, group sync
that ends open sessions), a Samba Active Directory (LDAPS with a certificate without Authority Key
Identifier, nested groups, disabled accounts, host name checking) and Nexus (OSV data copied in with
`osv-mirror`, vulnerabilities found without internet).

It runs in GitHub Actions (`.github/workflows/e2e.yml`) on every change to the code and weekly. To run it on
your own Linux machine with Docker:

```sh
echo "127.0.0.1 keycloak.localhost" | sudo tee -a /etc/hosts     # if *.localhost doesn't resolve already
docker compose -f demo/docker-compose.yml -f e2e/docker-compose.e2e.yml up -d --build
docker compose -f demo/docker-compose.yml -f e2e/docker-compose.e2e.yml logs -f setup   # until "Done"
pip install httpx && python e2e/run.py
docker compose -f demo/docker-compose.yml -f e2e/docker-compose.e2e.yml down -v
```
