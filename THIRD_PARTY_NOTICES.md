# Third-Party Notices & Open-Source Licenses

IdentityForge original source code and documentation are licensed under the **Apache License, Version 2.0** ([`LICENSE`](./LICENSE)).

All enterprise infrastructure and IAM platforms integrated into the laboratory remain the property of their respective authors under open-source or permanent free-edition licenses (`₹0` software budget):

| Component | Upstream Project / Image | License | Upstream Documentation |
| --- | --- | --- | --- |
| **Evolveum midPoint** | `evolveum/midpoint:4.9.9-alpine` | EUPL v1.1 / Apache 2.0 | https://docs.evolveum.com/midpoint/ |
| **Samba AD DC** | Ubuntu `24.04` `samba-ad-dc` | GPLv3 | https://wiki.samba.org/ |
| **GLPI Community** | `glpi/glpi:11.0.14` | GPLv3 / AGPLv3 | https://help.glpi-project.org/ |
| **Keycloak** | `quay.io/keycloak/keycloak:26.8.2` | Apache License 2.0 | https://www.keycloak.org/docs/latest/server_admin/ |
| **Open Policy Agent** | `openpolicyagent/opa:1.23.0-static` | Apache License 2.0 | https://www.openpolicyagent.org/docs/ |
| **Grafana OSS** | `grafana/grafana-oss:11.4.0` | AGPLv3 | https://grafana.com/docs/grafana/latest/ |
| **Nextcloud** | `nextcloud:31.0.14-apache` | AGPLv3 | https://docs.nextcloud.com/ |
| **JumpServer Community** | `jumpserver/jms_all:v4.10.22` | GPLv3 | https://github.com/jumpserver/jumpserver |
| **OpenBao** | `quay.io/openbao/openbao:2.1.0` | MPL 2.0 | https://openbao.org/docs/ |
| **Wazuh Stack** | `wazuh/wazuh-{manager,indexer,dashboard}:4.10.5` | GPLv2 / Apache 2.0 | https://documentation.wazuh.com/ |
| **PostgreSQL / MariaDB / Redis** | `postgres:16-alpine`, `mariadb:10.11`, `redis:7-alpine` | PostgreSQL / GPLv2 / BSD/RSAL | — |
| **NGINX / CoreDNS / Mailpit** | `nginx:1.27-alpine`, `coredns/coredns:1.12.0`, `axllent/mailpit:v1.21` | BSD-2 / Apache 2.0 / MIT | — |

Original source code avoids copying third-party server binaries or proprietary codebases; Docker Compose references official upstream container images directly.
