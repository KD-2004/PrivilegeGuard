#!/usr/bin/env bash
set -euo pipefail

# Copy custom Nexora rules, decoders, and GLPI webhook integrator after 0-wazuh-init populates /var/ossec
if [[ -f /nexora-wazuh/local_rules.xml ]]; then
  cp -f /nexora-wazuh/local_rules.xml /var/ossec/etc/rules/local_rules.xml
  chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml
  chmod 660 /var/ossec/etc/rules/local_rules.xml
fi

if [[ -f /nexora-wazuh/local_decoder.xml ]]; then
  cp -f /nexora-wazuh/local_decoder.xml /var/ossec/etc/decoders/local_decoder.xml
  chown wazuh:wazuh /var/ossec/etc/decoders/local_decoder.xml
  chmod 660 /var/ossec/etc/decoders/local_decoder.xml
fi

if [[ -f /nexora-wazuh/custom-glpi-webhook.py ]]; then
  cp -f /nexora-wazuh/custom-glpi-webhook.py /var/ossec/integrations/custom-glpi
  chown root:wazuh /var/ossec/integrations/custom-glpi
  chmod 750 /var/ossec/integrations/custom-glpi
fi

touch /var/ossec/logs/identityforge.json
chown wazuh:wazuh /var/ossec/logs/identityforge.json
chmod 660 /var/ossec/logs/identityforge.json

OSSEC_CONF="/var/ossec/etc/ossec.conf"
if [[ -f "${OSSEC_CONF}" ]] && ! grep -q "identityforge.json" "${OSSEC_CONF}"; then
  python3 -c '
p = "/var/ossec/etc/ossec.conf"
txt = open(p, encoding="utf-8").read()
snippet = """  <localfile>
    <log_format>json</log_format>
    <location>/var/ossec/logs/identityforge.json</location>
  </localfile>
  <integration>
    <name>custom-glpi</name>
    <level>8</level>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>"""
idx = txt.rfind("</ossec_config>")
if idx != -1:
    txt = txt[:idx] + snippet + txt[idx + len("</ossec_config>"):]
    open(p, "w", encoding="utf-8").write(txt)
'
fi
