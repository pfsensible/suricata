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

# TODO - Check for validity - what parameters are actually required when creating a new suricata_global?
SURICATA_GLOBAL_REQUIRED_IF = []
REDACTED_CREDENTIAL = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"

# TODO - Review this for clues for input validation.  Search for functions in the below require_once files in /etc and /usr/local/pfSense/include
PHP_VALIDATION = r"""
require_once("guiconfig.inc");
require_once("/usr/local/pkg/suricata/suricata.inc");



"""

# TODO - Add validation and parsing methods for parameters that require it
SURICATA_GLOBAL_ARG_ROUTE = dict(
    # TODO - These are just examples
    #    authorizedkeys=dict(parse=p2o_ssh_pub_key),
    #    password=dict(validate=validate_password),
)

# TODO - Check for validity - what are default values when creating a new suricata_global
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

// If any rule sets are being turned off, then remove them
// from the active rules section of each interface.  Start
// by building an arry of prefixes for the disabled rules.
$disabled_rules = array();
$disable_ips_policy = false;
if (config_get_path('installedpackages/suricata/config/0/enable_vrt_rules') == 'off') {
        $disabled_rules[] = VRT_FILE_PREFIX;
        $disable_ips_policy = true;
}
if (config_get_path('installedpackages/suricata/config/0/snortcommunityrules') == 'off')
        $disabled_rules[] = GPL_FILE_PREFIX;
if (config_get_path('installedpackages/suricata/config/0/enable_etopen_rules') == 'off')
        $disabled_rules[] = ET_OPEN_FILE_PREFIX;
if (config_get_path('installedpackages/suricata/config/0/enable_etpro_rules') == 'off')
        $disabled_rules[] = ET_PRO_FILE_PREFIX;

if (config_get_path('installedpackages/suricata/config/0/enable_feodo_botnet_c2_rules') == 'off')
        $disabled_rules[] = "feodotracker";
if (config_get_path('installedpackages/suricata/config/0/enable_abuse_ssl_blacklist_rules') == 'off')
        $disabled_rules[] = "sslblacklist_tls_cert";

if (empty($enabled_extra_rules))
        $disabled_rules[] = EXTRARULE_FILE_PREFIX;

// Now walk all the configured interface rulesets and remove
// any matching the disabled ruleset prefixes.
foreach (config_get_path('installedpackages/suricata/rule', []) as $idx => &$iface) {
        // Disable Snort IPS policy if Snort rules are disabled
        if ($disable_ips_policy) {
                $iface['ips_policy_enable'] = 'off';
                unset($iface['ips_policy']);
        }
        $enabled_rules = explode("||", $iface['rulesets']);
        foreach ($enabled_rules as $k => $v) {
                foreach ($disabled_rules as $d) {
                        if (strpos(trim($v), $d) !== false) {
                                unset($enabled_rules[$k]);
                                continue;
                        } elseif (!empty($enabled_extra_rules)) {
                                foreach ($enabled_extra_rules as $exrule) {
                                        if (strpos(trim($v), EXTRARULE_FILE_PREFIX . $exrule)) {
                                                unset($enabled_rules[$k]);
                                                continue 2;
                                        }
                                }
                        }
                }
        }
        $iface['rulesets'] = implode("||", $enabled_rules);
        config_set_path("installedpackages/suricata/rule/{$idx}", $iface);
}
// Release the config array reference we used
unset($iface);

// If deprecated rules should be removed, then do it
if (config_get_path('installedpackages/suricata/config/0/hide_deprecated_rules') == "on") {
        syslog(LOG_NOTICE, gettext("[Suricata] Hide Deprecated Rules is enabled.  Removing obsoleted rules categories."));
        suricata_remove_dead_rules();
}

/* Check and adjust format of Rule Update Starttime string to add colon and leading zero if necessary */
if ($_POST['autoruleupdatetime']) {
        $pos = strpos($_POST['autoruleupdatetime'], ":");
        if ($pos === false) {
                $tmp = str_pad($_POST['autoruleupdatetime'], 4, "0", STR_PAD_LEFT);
                $_POST['autoruleupdatetime'] = substr($tmp, 0, 2) . ":" . substr($tmp, -2);
        }
        config_set_path('installedpackages/suricata/config/0/autoruleupdatetime', str_pad(html_entity_decode(
$_POST['autoruleupdatetime']), 4, "0", STR_PAD_LEFT));
}

/* Toggle cron task for GeoIP database updates if setting was changed */
if (config_get_path('installedpackages/suricata/config/0/autogeoipupdate') == 'on'
    && !suricata_cron_job_exists("/usr/local/pkg/suricata/suricata_geoipupdate.php")) {
        include("/usr/local/pkg/suricata/suricata_geoipupdate.php");
        install_cron_job("/usr/bin/nice -n20 /usr/local/bin/php-cgi -f /usr/local/pkg/suricata/suricata_geoipupdate.php", TRUE, 0, 0, 8, "*", "*", "root");
}
elseif (config_get_path('installedpackages/suricata/config/0/autogeoipupdate') == 'off'
        && suricata_cron_job_exists("/usr/local/pkg/suricata/suricata_geoipupdate.php"))
        install_cron_job("/usr/local/pkg/suricata/suricata_geoipupdate.php", FALSE);

/* create passlist and homenet file, then sync files */
sync_suricata_package_config();
"""


class PFSensesuricataGlobalModule(PFSenseModuleConfigBase):
    """module managing pfsense suricata_global configuration"""

    ##############################
    # unit tests
    #
    # Must be class method for unit test usage
    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return SURICATA_GLOBAL_ARGUMENT_SPEC

    def __init__(self, module, pfsense=None):
        super(PFSensesuricataGlobalModule, self).__init__(
            module,
            pfsense,
            package="suricata",
            root="suricata",
            node="config",
            arg_route=SURICATA_GLOBAL_ARG_ROUTE,
            bool_style="on",
            create_default=SURICATA_GLOBAL_CREATE_DEFAULT,
        )

    # bool_values=SURICATA_GLOBAL_BOOL_VALUES,

    # TODO - Emit warning if needed:
    # Suricata requires Hardware Checksum Offloading, Hardware TCP Segmentation Offloading, and Hardware Large Receive Offloading
    # to be disabled under System > Advanced > Networking.
    ##############################
    # run
    #
    def _update(self):
        """make the target pfsense reload"""
        return self.pfsense.phpshell(SURICATA_GLOBAL_PHP_COMMAND_SET)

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
    def _get_obj_name():
        """return obj's name"""
        return "suricata_global"


def main():
    module = AnsibleModule(argument_spec=SURICATA_GLOBAL_ARGUMENT_SPEC, required_if=SURICATA_GLOBAL_REQUIRED_IF, supports_check_mode=True)

    pfmodule = PFSensesuricataGlobalModule(module)
    # Pass params for testing framework
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
