#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_suricata_global
short_description: Manage global Suricata settings on pfSense
version_added: "0.1.0"
description:
  - Configures global Suricata settings, including rule sources, update schedules, and logging.
requirements:
  - The Suricata package must be installed on pfSense.
notes:
  - For enabled Suricata interfaces, disable checksum, TCP segmentation, and large receive offloading under System > Advanced > Networking.
author: Orion Poplawski (@opoplawski)
options:
  enable_etopen_rules:
    description: Enables the Emerging Threats Open (ET Open) ruleset.
    type: bool
  enable_etopen_custom_url:
    description: Uses I(etopen_custom_rule_url) as the ET Open download source.
    type: bool
  etopen_custom_rule_url:
    description:
      - Complete URL of the ET Open rules archive, including the filename.
      - Suricata expects an accompanying checksum at the URL with C(.md5) appended.
    type: str
  enable_etpro_rules:
    description: Enables the Emerging Threats Pro (ET Pro) subscription ruleset.
    type: bool
  enable_etpro_custom_url:
    description: Uses I(etpro_custom_rule_url) as the ET Pro download source.
    type: bool
  etpro_custom_rule_url:
    description:
      - Complete URL of the ET Pro rules archive, including the filename.
      - Suricata expects an accompanying checksum at the URL with C(.md5) appended.
    type: str
  etprocode:
    description: Subscription code for ET Pro downloads.
    type: str
  enable_vrt_rules:
    description: Enables Snort Registered User or Subscriber rules.
    type: bool
  enable_snort_custom_url:
    description: Uses I(snort_custom_url) as the Snort rules download source.
    type: bool
  snort_custom_url:
    description:
      - Complete URL of the Snort rules archive, including the filename.
      - Suricata expects an accompanying checksum at the URL with C(.md5) appended.
    type: str
  snort_rules_file:
    description: Bare filename of the Snort rules archive.
    type: str
  oinkcode:
    description: Snort Oinkcode used to download registered or subscriber rules.
    type: str
  snortcommunityrules:
    description: Enables the Snort GPLv2 Community ruleset.
    type: bool
  enable_gplv2_custom_url:
    description: Uses I(gplv2_custom_url) as the Snort GPLv2 Community rules download source.
    type: bool
  gplv2_custom_url:
    description:
      - Complete URL of the Snort GPLv2 Community rules archive, including the filename.
      - Suricata expects an accompanying checksum at the URL with C(.md5) appended.
    type: str
  enable_feodo_botnet_c2_rules:
    description: Enables the Feodo Tracker botnet command-and-control IP ruleset.
    type: bool
  enable_abuse_ssl_blacklist_rules:
    description: Enables the Abuse.ch SSL certificate fingerprint ruleset.
    type: bool
  hide_deprecated_rules:
    description: Hides deprecated rule categories in the web interface and removes them from the configuration.
    type: bool
  enable_extra_rules:
    description:
      - Enables downloads from extra rule sources configured in Suricata.
      - Configure the source entries in the pfSense web interface.
      - The module stores I(name0), I(url0), and I(md50) as global settings outside the source entries.
    type: bool
  name0:
    description: Name field for the first extra rule source.
    type: str
  url0:
    description: URL field for the first extra rule source. The URL can point to a rules file or a C(.tar.gz) archive.
    type: str
  md50:
    description: MD5 check field for the first extra rule source. The checksum URL is the source URL with C(.md5) appended.
    type: bool
  autoruleupdate:
    description: Interval between automatic rule updates. Use C(never_up) to disable scheduled updates.
    choices: ['never_up', '6h_up', '12h_up', '1d_up', '4d_up', '7d_up', '28d_up']
    type: str
  autoruleupdatetime:
    description:
      - Start time for scheduled rule updates in 24-hour C(HH:MM) format.
      - A time without a colon is also accepted and normalized before saving.
      - When initializing a new global configuration, the module uses C(00:17).
    type: str
  live_swap_updates:
    description: Reloads updated rules while Suricata is running, avoiding a service restart.
    type: bool
  autogeoipupdate:
    description: Enables automatic updates of the MaxMind GeoLite2 country database.
    type: bool
  maxmind_geoipdb_uid:
    description: MaxMind account ID used to download the GeoLite2 database.
    type: str
  maxmind_geoipdb_key:
    description:
      - MaxMind license key used to download the GeoLite2 database.
      - The key is redacted in the configuration diff and reported commands.
    type: str
  rm_blocked:
    description:
      - Time after which Suricata removes hosts from the block table in Legacy Mode.
      - Use C(never_b) to disable expiration. This option applies only to Legacy Mode.
    choices: ['never_b', '15m_b', '30m_b', '1h_b', '3h_b', '6h_b', '12h_b', '1d_b', '4d_b', '7d_b', '28d_b']
    type: str
  log_to_systemlog:
    description: Sends Suricata messages to the pfSense system log.
    type: bool
  log_to_systemlog_facility:
    description: Syslog facility used for Suricata messages.
    choices: ['authpriv', 'daemon', 'kern', 'security', 'syslog', 'user', 'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7']
    type: str
  log_to_systemlog_priority:
    description: Syslog priority used for Suricata messages.
    choices: ['debug', 'config', 'perf', 'error', 'warning', 'notice', 'info']
    type: str
  forcekeepsettings:
    description: Retains Suricata settings when the package is uninstalled.
    type: bool
  clearblocks:
    description: Clears hosts blocked by Suricata when the package is uninstalled.
    type: bool
  update_notify:
    description: Enables notifications for rule, GeoIP, and IQRisk updates.
    type: bool
  rule_categories_notify:
    description: Enables notifications when new rule categories become available.
    type: bool
"""

EXAMPLES = r"""
- name: Enable ET Open and schedule rule updates every 12 hours
  pfsensible.suricata.pfsense_suricata_global:
    enable_etopen_rules: true
    enable_etopen_custom_url: false
    autoruleupdate: 12h_up
    autoruleupdatetime: "02:17"
    live_swap_updates: true

- name: Send Suricata notices to the pfSense system log
  pfsensible.suricata.pfsense_suricata_global:
    log_to_systemlog: true
    log_to_systemlog_facility: local1
    log_to_systemlog_priority: notice

- name: Enable GeoLite2 updates using credentials stored in Ansible Vault
  pfsensible.suricata.pfsense_suricata_global:
    autogeoipupdate: true
    maxmind_geoipdb_uid: "{{ vault_maxmind_account_id }}"
    maxmind_geoipdb_key: "{{ vault_maxmind_license_key }}"
"""

RETURN = r"""
commands:
    description: the set of commands that would be pushed to the remote device (if pfSense had a CLI).
    returned: always
    type: list
    sample: ["update suricata_global set ..."]
"""

import re

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.module_config_base import PFSenseModuleConfigBase

SURICATA_GLOBAL_ARGUMENT_SPEC = dict(
    enable_etopen_rules=dict(type="bool"),
    enable_etopen_custom_url=dict(type="bool"),
    etopen_custom_rule_url=dict(type="str"),
    enable_etpro_rules=dict(type="bool"),
    enable_etpro_custom_url=dict(type="bool"),
    etpro_custom_rule_url=dict(type="str"),
    etprocode=dict(type="str"),
    enable_vrt_rules=dict(type="bool"),
    enable_snort_custom_url=dict(type="bool"),
    snort_custom_url=dict(type="str"),
    snort_rules_file=dict(type="str"),
    oinkcode=dict(type="str"),
    snortcommunityrules=dict(type="bool"),
    enable_gplv2_custom_url=dict(type="bool"),
    gplv2_custom_url=dict(type="str"),
    enable_feodo_botnet_c2_rules=dict(type="bool"),
    enable_abuse_ssl_blacklist_rules=dict(type="bool"),
    hide_deprecated_rules=dict(type="bool"),
    enable_extra_rules=dict(type="bool"),
    name0=dict(type="str"),
    url0=dict(type="str"),
    md50=dict(type="bool"),
    autoruleupdate=dict(type="str", choices=["never_up", "6h_up", "12h_up", "1d_up", "4d_up", "7d_up", "28d_up"]),
    autoruleupdatetime=dict(type="str"),
    live_swap_updates=dict(type="bool"),
    autogeoipupdate=dict(type="bool"),
    maxmind_geoipdb_uid=dict(type="str"),
    maxmind_geoipdb_key=dict(type="str", no_log=True),
    rm_blocked=dict(type="str", choices=["never_b", "15m_b", "30m_b", "1h_b", "3h_b", "6h_b", "12h_b", "1d_b", "4d_b", "7d_b", "28d_b"]),
    log_to_systemlog=dict(type="bool"),
    log_to_systemlog_facility=dict(
        type="str",
        choices=["authpriv", "daemon", "kern", "security", "syslog", "user", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"],
    ),
    log_to_systemlog_priority=dict(type="str", choices=["debug", "config", "perf", "error", "warning", "notice", "info"]),
    forcekeepsettings=dict(type="bool"),
    clearblocks=dict(type="bool"),
    update_notify=dict(type="bool"),
    rule_categories_notify=dict(type="bool"),
)

REDACTED_CREDENTIAL = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
SURICATA_GLOBAL_BOOL_VALUES = {name: ("off", "on") for name, spec in SURICATA_GLOBAL_ARGUMENT_SPEC.items() if spec["type"] == "bool"}


def _validate_update_time(module, value):
    if value and not re.fullmatch(r"([01]?[0-9]|2[0-3]):?[0-5][0-9]", value):
        raise ValueError("autoruleupdatetime must be a valid 24-hour time (HH:MM).")


def _parse_update_time(module, name, params, obj):
    value = params[name].replace(":", "")
    obj[name] = "{0}:{1}".format(value[:-2].zfill(2), value[-2:]) if value else ""


# Defaults apply only when the Suricata global configuration is missing.
SURICATA_GLOBAL_CREATE_DEFAULT = dict(
    etopen_custom_rule_url="",
    etpro_custom_rule_url="",
    etprocode="",
    snort_custom_url="",
    snort_rules_file="",
    oinkcode="",
    gplv2_custom_url="",
    name0="",
    url0="",
    autoruleupdate="never_up",
    autoruleupdatetime="00:17",
    maxmind_geoipdb_uid="",
    maxmind_geoipdb_key="",
    rm_blocked="never_b",
    log_to_systemlog_facility="local1",
    log_to_systemlog_priority="notice",
)

SURICATA_GLOBAL_PHP_COMMAND_SET = r"""
require_once("/usr/local/pkg/suricata/suricata.inc");

$settings = config_get_path('installedpackages/suricata/config/0', []);
$rule_path = 'installedpackages/suricata/rule';
$rule_sources = [
    'enable_vrt_rules' => VRT_FILE_PREFIX,
    'snortcommunityrules' => GPL_FILE_PREFIX,
    'enable_etopen_rules' => ET_OPEN_FILE_PREFIX,
    'enable_etpro_rules' => ET_PRO_FILE_PREFIX,
    'enable_feodo_botnet_c2_rules' => 'feodotracker',
    'enable_abuse_ssl_blacklist_rules' => 'sslblacklist_tls_cert',
    'enable_extra_rules' => EXTRARULE_FILE_PREFIX,
];

$disabled_prefixes = [];
foreach ($rule_sources as $setting => $prefix) {
    if (($settings[$setting] ?? null) === 'off') {
        $disabled_prefixes[] = $prefix;
    }
}

$original_rules = config_get_path($rule_path, []);
if ($disabled_prefixes) {
    $rules = $original_rules;
    foreach ($rules as &$iface) {
        if (($settings['enable_vrt_rules'] ?? null) === 'off') {
            $iface['ips_policy_enable'] = 'off';
            unset($iface['ips_policy']);
        }
        if (!isset($iface['rulesets'])) {
            continue;
        }
        $enabled_rules = explode("||", $iface['rulesets']);
        foreach ($enabled_rules as $key => $ruleset) {
            foreach ($disabled_prefixes as $prefix) {
                if (strpos(ltrim($ruleset), $prefix) === 0) {
                    unset($enabled_rules[$key]);
                    break;
                }
            }
        }
        $iface['rulesets'] = implode("||", $enabled_rules);
    }
    unset($iface);
    if ($original_rules !== $rules) {
        config_set_path($rule_path, $rules);
    }
}

if (($settings['hide_deprecated_rules'] ?? null) === 'on') {
    suricata_remove_dead_rules();
}
if ($original_rules !== config_get_path($rule_path, [])) {
    write_config("Suricata pkg: updated rule categories after changing global settings.");
}

$geoip_script = '/usr/local/pkg/suricata/suricata_geoipupdate.php';
$geoip_updates = $settings['autogeoipupdate'] ?? null;
if ($geoip_updates === 'on' && !suricata_cron_job_exists($geoip_script)) {
    include($geoip_script);
    install_cron_job("/usr/bin/nice -n20 /usr/local/bin/php-cgi -f {$geoip_script}", true, 0, 0, 8, "*", "*", "root");
} elseif ($geoip_updates === 'off' && suricata_cron_job_exists($geoip_script)) {
    install_cron_job($geoip_script, false);
}

sync_suricata_package_config();
"""


class PFSenseSuricataGlobalModule(PFSenseModuleConfigBase):
    """module managing pfsense suricata_global configuration"""

    ##############################
    # unit tests
    #
    # Must be class method for unit test usage
    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return SURICATA_GLOBAL_ARGUMENT_SPEC

    ##############################
    # init
    #
    def __init__(self, module, pfsense=None):
        super().__init__(
            module,
            pfsense,
            name="pfsense_suricata_global",
            package="suricata",
            root="suricata",
            node="config",
            arg_route={"autoruleupdatetime": {"validate": _validate_update_time, "parse": _parse_update_time}},
            bool_values=SURICATA_GLOBAL_BOOL_VALUES,
            create_default=SURICATA_GLOBAL_CREATE_DEFAULT.copy(),
            update_php=SURICATA_GLOBAL_PHP_COMMAND_SET,
        )

    ##############################
    # run
    #
    def commit_changes(self):
        # The previous key can predate the Ansible invocation.
        for side in ("before", "after"):
            if self.diff[side].get("maxmind_geoipdb_key"):
                self.diff[side] = dict(self.diff[side], maxmind_geoipdb_key=REDACTED_CREDENTIAL)
        super().commit_changes()

    ##############################
    # Logging
    #
    def format_cli_field(self, after, field, *args, **kwargs):
        if field == "maxmind_geoipdb_key" and after.get(field):
            after = {field: REDACTED_CREDENTIAL}
        return super().format_cli_field(after, field, *args, **kwargs)

    @staticmethod
    def fvalue_bool(value):
        return "False" if value == "off" else PFSenseModuleConfigBase.fvalue_bool(value)


def main():
    module = AnsibleModule(argument_spec=SURICATA_GLOBAL_ARGUMENT_SPEC, supports_check_mode=True)

    pfmodule = PFSenseSuricataGlobalModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
