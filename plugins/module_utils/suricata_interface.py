# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Orion Poplawski <orion@nwra.com>
# Copyright: (c) 2019, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type
import base64
import random
import re
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase

PARSER_MODES = ["yes", "no", "detection-only"]
SYSLOG_FACILITIES = ["auth", "authpriv", "daemon", "kern", "security", "syslog", "user"] + [f"local{i}" for i in range(8)]

RULE_LIST_OPTIONS = (
    "rule_sid_force_alert",
    "rule_sid_force_drop",
    "rule_sid_force_reject",
    "rule_sid_off",
    "rule_sid_on",
    "rulesets",
)

EVE_LIST_OPTIONS = (
    "eve_log_http_extended_headers",
    "eve_log_smtp_extended_fields",
    "eve_log_tls_extended_fields",
)

BASE64_OPTIONS = (
    "configpassthru",
    "customrules",
    "eve_output_socket",
    "file_store_logdir",
    "http_log_socket",
    "suricata_telegraf_unix_socket_name",
    "tls_log_socket",
)

ITEM_LIST_OPTIONS = ("custom_vars", "host_os_policy", "iplist_files", "libhtp_policy")
REDACTED_CONFIG = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
RULE_BUILD_OPTIONS = (
    "interface",
    "uuid",
    "enable",
    "autoflowbitrules",
    "block_drops_only",
    "customrules",
    "ips_mode",
    "ips_policy",
    "ips_policy_enable",
    "ips_policy_mode",
    "sid_state_order",
    "disable_sid_file",
    "drop_sid_file",
    "enable_sid_file",
    "modify_sid_file",
    "reject_sid_file",
) + RULE_LIST_OPTIONS


def sync_suricata(pfsense, rebuild=False):
    php = 'require_once("suricata/suricata.inc");\n'
    if rebuild:
        php += "global $rebuild_rules;\n$rebuild_rules = true;\n"
    return pfsense.phpshell(php + "sync_suricata_package_config();")


SURICATA_INTERFACE_ARGUMENT_SPEC = dict(
    state=dict(default="present", choices=["present", "absent"]),
    start=dict(type="bool", default=False),
    interface=dict(required=True, type="str"),
    descr=dict(type="str"),
    uuid=dict(type="int"),
    alertsystemlog=dict(type="bool"),
    alertsystemlog_facility=dict(type="str", choices=SYSLOG_FACILITIES),
    alertsystemlog_priority=dict(type="str"),
    app_layer_error_policy=dict(type="str", choices=["drop-flow", "pass-flow", "bypass", "drop-packet", "pass-packet", "reject", "ignore"]),
    append_http_log=dict(type="bool"),
    append_stats_log=dict(type="bool"),
    append_tls_log=dict(type="bool"),
    asn1_max_frames=dict(type="int"),
    autoflowbitrules=dict(type="bool"),
    autofp_scheduler=dict(type="str", choices=["hash", "ippair"]),
    bittorrent_parser=dict(type="str", choices=PARSER_MODES),
    block_drops_only=dict(type="bool"),
    blockoffenders=dict(type="bool"),
    blockoffendersip=dict(type="str", choices=["src", "dst", "both"]),
    blockoffenderskill=dict(type="bool"),
    configpassthru=dict(type="str", no_log=True),
    custom_vars=dict(
        type="list",
        elements="dict",
        options=dict(
            name=dict(type="str", required=True),
            type=dict(type="str", required=True, choices=["server", "port"]),
            value=dict(type="str", required=True),
        ),
    ),
    customrules=dict(type="str"),
    dcerpc_parser=dict(type="str", choices=PARSER_MODES),
    def_dnp3_ports=dict(type="str"),
    def_aim_servers=dict(type="str"),
    def_dnp3_client=dict(type="str"),
    def_dnp3_server=dict(type="str"),
    def_dns_servers=dict(type="str"),
    def_enip_client=dict(type="str"),
    def_enip_server=dict(type="str"),
    def_file_data_ports=dict(type="str"),
    def_ftp_ports=dict(type="str"),
    def_ftp_servers=dict(type="str"),
    def_http_ports=dict(type="str"),
    def_http_servers=dict(type="str"),
    def_modbus_client=dict(type="str"),
    def_modbus_server=dict(type="str"),
    def_oracle_ports=dict(type="str"),
    def_shellcode_ports=dict(type="str"),
    def_sip_ports=dict(type="str"),
    def_sip_servers=dict(type="str"),
    def_smtp_servers=dict(type="str"),
    def_sql_servers=dict(type="str"),
    def_ssh_ports=dict(type="str"),
    def_ssh_servers=dict(type="str"),
    def_telnet_servers=dict(type="str"),
    defrag_memcap_policy=dict(type="str", choices=["bypass", "drop-packet", "pass-packet", "reject", "ignore"]),
    delayed_detect=dict(type="bool"),
    detect_eng_profile=dict(type="str", choices=["low", "medium", "high"]),
    dhcp_parser=dict(type="str", choices=PARSER_MODES),
    disable_sid_file=dict(type="str"),
    dns_global_memcap=dict(type="int"),
    dns_parser_tcp=dict(type="str", choices=PARSER_MODES),
    dns_parser_tcp_ports=dict(type="str"),
    dns_parser_udp=dict(type="str", choices=PARSER_MODES),
    dns_parser_udp_ports=dict(type="str"),
    dns_request_flood_limit=dict(type="int"),
    dns_state_memcap=dict(type="int"),
    drop_sid_file=dict(type="str"),
    enable=dict(type="bool"),
    enable_async_sessions=dict(type="bool"),
    enable_eve_log=dict(type="bool"),
    enable_file_store=dict(type="bool"),
    enable_http_log=dict(type="bool"),
    enable_iprep=dict(type="bool"),
    enable_midstream_sessions=dict(type="bool"),
    enable_pcap_log=dict(type="bool"),
    enable_sid_file=dict(type="str"),
    enable_stats_collection=dict(type="bool"),
    enable_stats_log=dict(type="bool"),
    enable_telegraf_stats=dict(type="bool"),
    enable_tls_log=dict(type="bool"),
    enable_tls_store=dict(type="bool"),
    enable_verbose_logging=dict(type="bool"),
    enip_parser=dict(type="str", choices=PARSER_MODES),
    eve_log_alert_drops=dict(type="bool"),
    eve_log_alerts=dict(type="bool"),
    eve_log_alerts_http=dict(type="bool"),
    eve_log_alerts_metadata=dict(type="bool"),
    eve_log_alerts_packet=dict(type="bool"),
    eve_log_alerts_payload=dict(type="str", choices=["off", "only-base64", "only-printable", "on"]),
    eve_log_alerts_tagged=dict(type="bool"),
    eve_log_alerts_verdict=dict(type="bool"),
    eve_log_alerts_xff=dict(type="bool"),
    eve_log_alerts_xff_deployment=dict(type="str", choices=["reverse", "forward"]),
    eve_log_alerts_xff_header=dict(type="str"),
    eve_log_alerts_xff_mode=dict(type="str", choices=["extra-data", "overwrite"]),
    eve_log_anomaly=dict(type="bool"),
    eve_log_anomaly_packethdr=dict(type="bool"),
    eve_log_anomaly_type_applayer=dict(type="bool"),
    eve_log_anomaly_type_decode=dict(type="bool"),
    eve_log_anomaly_type_stream=dict(type="bool"),
    eve_log_bittorrent=dict(type="bool"),
    eve_log_dhcp=dict(type="bool"),
    eve_log_dhcp_extended=dict(type="bool"),
    eve_log_dns=dict(type="bool"),
    eve_log_drop=dict(type="bool"),
    eve_log_drops=dict(type="bool"),
    eve_log_drops_flows=dict(type="str", choices=["all", "start"]),
    eve_log_drops_verdict=dict(type="bool"),
    eve_log_ethernet=dict(type="bool"),
    eve_log_files=dict(type="bool"),
    eve_log_files_hash=dict(type="str", choices=["none", "md5", "sha1", "sha256"]),
    eve_log_files_magic=dict(type="bool"),
    eve_log_flow=dict(type="bool"),
    eve_log_ftp=dict(type="bool"),
    eve_log_http=dict(type="bool"),
    eve_log_http2=dict(type="bool"),
    eve_log_http_extended=dict(type="bool"),
    eve_log_http_extended_headers=dict(type="list", elements="str"),
    eve_log_ikev2=dict(type="bool"),
    eve_log_krb5=dict(type="bool"),
    eve_log_mqtt=dict(type="bool"),
    eve_log_netflow=dict(type="bool"),
    eve_log_nfs=dict(type="bool"),
    eve_log_pgsql=dict(type="bool"),
    eve_log_quic=dict(type="bool"),
    eve_log_rdp=dict(type="bool"),
    eve_log_rfb=dict(type="bool"),
    eve_log_sip=dict(type="bool"),
    eve_log_smb=dict(type="bool"),
    eve_log_smtp=dict(type="bool"),
    eve_log_smtp_extended=dict(type="bool"),
    eve_log_smtp_extended_fields=dict(type="list", elements="str"),
    eve_log_snmp=dict(type="bool"),
    eve_log_ssh=dict(type="bool"),
    eve_log_stats=dict(type="bool"),
    eve_log_stats_deltas=dict(type="bool"),
    eve_log_stats_threads=dict(type="bool"),
    eve_log_stats_totals=dict(type="bool"),
    eve_log_tftp=dict(type="bool"),
    eve_log_tls=dict(type="bool"),
    eve_log_tls_extended=dict(type="bool"),
    eve_log_tls_extended_fields=dict(type="list", elements="str"),
    eve_output_socket=dict(type="str"),
    eve_output_type=dict(type="str", choices=["regular", "syslog", "redis", "unix_dgram", "unix_stream"]),
    eve_redis_key=dict(type="str", no_log=False),
    eve_redis_mode=dict(type="str", choices=["list", "rpush", "channel"]),
    eve_redis_port=dict(type="int"),
    eve_redis_server=dict(type="str"),
    eve_systemlog_facility=dict(type="str", choices=SYSLOG_FACILITIES),
    eve_systemlog_priority=dict(type="str"),
    externallistname=dict(type="str"),
    file_store_logdir=dict(type="str"),
    flow_emerg_recovery=dict(type="int"),
    flow_hash_size=dict(type="int"),
    flow_icmp_emerg_established_timeout=dict(type="int"),
    flow_icmp_emerg_new_timeout=dict(type="int"),
    flow_icmp_established_timeout=dict(type="int"),
    flow_icmp_new_timeout=dict(type="int"),
    flow_memcap=dict(type="int"),
    flow_memcap_policy=dict(type="str", choices=["bypass", "drop-packet", "pass-packet", "reject", "ignore"]),
    flow_prealloc=dict(type="int"),
    flow_prune=dict(type="int"),
    flow_tcp_closed_timeout=dict(type="int"),
    flow_tcp_emerg_closed_timeout=dict(type="int"),
    flow_tcp_emerg_established_timeout=dict(type="int"),
    flow_tcp_emerg_new_timeout=dict(type="int"),
    flow_tcp_established_timeout=dict(type="int"),
    flow_tcp_new_timeout=dict(type="int"),
    flow_udp_emerg_established_timeout=dict(type="int"),
    flow_udp_emerg_new_timeout=dict(type="int"),
    flow_udp_established_timeout=dict(type="int"),
    flow_udp_new_timeout=dict(type="int"),
    frag_hash_size=dict(type="int"),
    frag_memcap=dict(type="int"),
    ftp_data_parser=dict(type="bool"),
    ftp_parser=dict(type="str", choices=PARSER_MODES),
    homelistname=dict(type="str"),
    host_hash_size=dict(type="int"),
    host_memcap=dict(type="int"),
    host_os_policy=dict(
        type="list",
        elements="dict",
        options=dict(
            name=dict(type="str", required=True),
            bind_to=dict(type="str", required=True),
            policy=dict(type="str", required=True),
        ),
    ),
    host_prealloc=dict(type="int"),
    http2_parser=dict(type="str", choices=PARSER_MODES),
    http_log_extended=dict(type="bool"),
    http_log_filetype=dict(type="str", choices=["regular", "unix_dgram", "unix_stream"]),
    http_log_socket=dict(type="str"),
    http_parser=dict(type="str", choices=PARSER_MODES),
    http_parser_memcap=dict(type="int"),
    ikev2_parser=dict(type="str", choices=PARSER_MODES),
    imap_parser=dict(type="str", choices=PARSER_MODES),
    inspect_recursion_limit=dict(type="int"),
    intf_promisc_mode=dict(type="bool"),
    intf_snaplen=dict(type="int"),
    ip_frag_timeout=dict(type="int"),
    ip_max_frags=dict(type="int"),
    ip_max_trackers=dict(type="int"),
    iplist_files=dict(type="list", elements="str"),
    iprep_catlist=dict(type="str"),
    ips_mode=dict(type="str", choices=["ips_mode_legacy", "ips_mode_inline"]),
    ips_netmap_threads=dict(type="str"),
    ips_policy=dict(type="str", choices=["connectivity", "balanced", "security", "max-detect"]),
    ips_policy_enable=dict(type="bool"),
    ips_policy_mode=dict(type="str", choices=["alert", "policy"]),
    krb5_parser=dict(type="str", choices=PARSER_MODES),
    libhtp_policy=dict(
        type="list",
        elements="dict",
        options=dict(
            name=dict(type="str", required=True),
            bind_to=dict(type="str", required=True),
            personality=dict(type="str", required=True),
            request_body_limit=dict(type="int", required=True),
            response_body_limit=dict(type="int", required=True),
            meta_field_limit=dict(type="int", required=True),
            double_decode_path=dict(type="bool", required=True),
            double_decode_query=dict(type="bool", required=True),
            uri_include_all=dict(type="bool", required=True),
        ),
    ),
    max_pcap_log_files=dict(type="int"),
    max_pcap_log_size=dict(type="int"),
    max_pending_packets=dict(type="int"),
    max_synack_queued=dict(type="int"),
    midstream_policy=dict(type="str", choices=["drop-flow", "pass-flow", "bypass", "drop-packet", "pass-packet", "reject", "ignore"]),
    modify_sid_file=dict(type="str"),
    mpm_algo=dict(type="str", choices=["auto", "ac", "ac-bs", "ac-ks", "hs"]),
    mqtt_parser=dict(type="str", choices=PARSER_MODES),
    msn_parser=dict(type="str", choices=PARSER_MODES),
    nfs_parser=dict(type="str", choices=PARSER_MODES),
    ntp_parser=dict(type="str", choices=PARSER_MODES),
    passlist_debug_log=dict(type="bool"),
    passlistname=dict(type="str", no_log=False),
    pcap_honor_pass_rules=dict(type="bool", no_log=False),
    pcap_log_conditional=dict(type="str", choices=["alerts", "all", "tag"]),
    pcap_use_stream_depth=dict(type="bool"),
    pgsql_parser=dict(type="str", choices=PARSER_MODES),
    quic_parser=dict(type="str", choices=PARSER_MODES),
    rdp_parser=dict(type="str", choices=PARSER_MODES),
    reassembly_depth=dict(type="int"),
    reassembly_memcap=dict(type="int"),
    reassembly_memcap_policy=dict(type="str", choices=["drop-flow", "pass-flow", "bypass", "drop-packet", "pass-packet", "reject", "ignore"]),
    reassembly_to_client_chunk=dict(type="int"),
    reassembly_to_server_chunk=dict(type="int"),
    reject_sid_file=dict(type="str"),
    rfb_parser=dict(type="str", choices=PARSER_MODES),
    rule_sid_force_alert=dict(type="list", elements="str"),
    rule_sid_force_drop=dict(type="list", elements="str"),
    rule_sid_force_reject=dict(type="list", elements="str"),
    rule_sid_off=dict(type="list", elements="str"),
    rule_sid_on=dict(type="list", elements="str"),
    rulesets=dict(type="list", elements="str"),
    runmode=dict(type="str", choices=["autofp", "workers", "single"]),
    sgh_mpm_context=dict(type="str", choices=["auto", "full", "single"]),
    sid_state_order=dict(type="str", choices=["disable_enable", "enable_disable"]),
    sip_parser=dict(type="str", choices=PARSER_MODES),
    smb_parser=dict(type="str", choices=PARSER_MODES),
    smtp_parser=dict(type="str", choices=PARSER_MODES),
    smtp_parser_compute_body_md5=dict(type="bool"),
    smtp_parser_decode_base64=dict(type="bool"),
    smtp_parser_decode_mime=dict(type="bool"),
    smtp_parser_decode_quoted_printable=dict(type="bool"),
    smtp_parser_extract_urls=dict(type="bool"),
    snmp_parser=dict(type="str", choices=PARSER_MODES),
    spm_algo=dict(type="str", choices=["auto", "bm", "hs"]),
    ssh_parser=dict(type="str", choices=PARSER_MODES),
    stats_upd_interval=dict(type="int"),
    stream_bypass=dict(type="bool"),
    stream_checksum_validation=dict(type="bool"),
    stream_drop_invalid=dict(type="bool"),
    stream_memcap=dict(type="int"),
    stream_memcap_policy=dict(type="str", choices=["drop-flow", "pass-flow", "bypass", "drop-packet", "pass-packet", "reject", "ignore"]),
    stream_prealloc_sessions=dict(type="int"),
    suppresslistname=dict(type="str"),
    suricata_telegraf_unix_socket_name=dict(type="str"),
    telnet_parser=dict(type="str", choices=PARSER_MODES),
    tftp_parser=dict(type="str", choices=PARSER_MODES),
    tls_detect_ports=dict(type="str"),
    tls_encrypt_handling=dict(type="str", choices=["default", "bypass", "full"]),
    tls_ja3_fingerprint=dict(type="bool"),
    tls_log_extended=dict(type="bool"),
    tls_log_filetype=dict(type="str", choices=["regular", "unix_dgram", "unix_stream"]),
    tls_log_socket=dict(type="str"),
    tls_parser=dict(type="str", choices=PARSER_MODES),
    tls_session_resumption=dict(type="bool"),
)


def _parse_rule_list(module, name, params, obj):
    obj[name] = "||".join(params[name])


def _parse_eve_list(module, name, params, obj):
    obj[name] = ", ".join(item.strip() for item in params[name])


def _parse_base64(module, name, params, obj):
    value = params[name]
    if name in ("configpassthru", "customrules"):
        value = value.replace("\r\n", "\n").replace("\r", "\n")
    obj[name] = base64.b64encode(value.encode("utf-8")).decode("ascii")


def _parse_item_list(module, name, params, obj):
    items = params[name]
    if not items:
        return
    if name == "libhtp_policy":
        xml_items = []
        for policy in items:
            xml_policy = {}
            for key, value in policy.items():
                xml_key = key if key == "bind_to" else key.replace("_", "-")
                xml_policy[xml_key] = str(value)
                if isinstance(value, bool):
                    xml_policy[xml_key] = "yes" if value else "no"
            xml_items.append(xml_policy)
        items = xml_items
    obj[name] = {"item": items}


def _parse_suppresslist(module, name, params, obj):
    if params[name]:
        obj[name] = params[name]


SURICATA_INTERFACE_ARG_ROUTE = {
    **{name: dict(parse=_parse_rule_list) for name in RULE_LIST_OPTIONS},
    **{name: dict(parse=_parse_eve_list) for name in EVE_LIST_OPTIONS},
    **{name: dict(parse=_parse_base64) for name in BASE64_OPTIONS},
    **{name: dict(parse=_parse_item_list) for name in ITEM_LIST_OPTIONS},
    "interface": {},
    "suppresslistname": dict(parse=_parse_suppresslist),
}
SURICATA_INTERFACE_BOOL_VALUES = {name: ("off", "on") for name, spec in SURICATA_INTERFACE_ARGUMENT_SPEC.items() if spec.get("type") == "bool"}
SURICATA_INTERFACE_BOOL_VALUES["eve_log_ethernet"] = ("no", "yes")

SURICATA_START_PHP = """
// Serialize concurrent Ansible starts while keeping the lock out of the child process.
$lock = fopen("{$g['varrun_path']}/suricata_{$device}{$uuid}_ansible_start.lock", 'ce');
if (!$lock || !flock($lock, LOCK_EX)) {
    echo json_encode(['error' => 'Unable to lock the Suricata interface for startup.']);
    return;
}
clearstatcache();
if (suricata_is_running($uuid, $device)) {
    echo json_encode(['changed' => false]);
    return;
}

// Load the saved package entry so startup uses the same settings as the GUI.
foreach (config_get_path('installedpackages/suricata/rule', []) as $rule) {
    if ($rule['interface'] !== $interface || (string)$rule['uuid'] !== $uuid) {
        continue;
    }
    if ($rule['enable'] !== 'on') {
        break;
    }
    global $rebuild_rules;
    $rebuild_rules = true;
    suricata_generate_yaml($rule);
    $rebuild_rules = false;
    clearstatcache();
    if (suricata_is_running($uuid, $device)) {
        echo json_encode(['changed' => false]);
        return;
    }
    unlink_if_exists("{$g['varrun_path']}/suricata_{$device}{$uuid}.pid");
    suricata_start($rule, $device);
    for ($attempt = 0; $attempt < 60; $attempt++) {
        sleep(1);
        clearstatcache();
        if (suricata_is_running($uuid, $device)) {
            echo json_encode(['changed' => true]);
            return;
        }
    }
    echo json_encode(['changed' => true, 'error' => 'Suricata did not start within 60 seconds. Check the Suricata interface log.']);
    return;
}
echo json_encode(['error' => 'The saved Suricata interface is missing or disabled.']);
"""


class PFSenseSuricataInterfaceModule(PFSenseModuleBase):
    """module managing pfsense suricata interfaces"""

    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return SURICATA_INTERFACE_ARGUMENT_SPEC

    ##############################
    # init
    #
    def __init__(self, module, pfsense=None):
        super().__init__(
            module,
            pfsense,
            name="pfsense_suricata_interface",
            key="interface",
            arg_route=SURICATA_INTERFACE_ARG_ROUTE,
            bool_values=SURICATA_INTERFACE_BOOL_VALUES,
            map_param=[("def_dnp3_ports", "def_DNP3_PORTS")],
        )

        pkgs_elt = self.pfsense.get_element("installedpackages")
        self.root_elt = pkgs_elt.find("suricata") if pkgs_elt is not None else None
        if self.root_elt is None:
            self.module.fail_json(msg="Unable to find suricata XML configuration entry. Are you sure suricata is installed?")

    ##############################
    # params processing
    #
    def _params_to_obj(self, obj=None):
        obj = super()._params_to_obj(obj)
        obj.pop("start", None)
        obj["interface"] = self._resolve_interface(obj["interface"])
        return obj

    def _validate_params(self):
        if self.params.get("start") and self.params["state"] != "present":
            self.module.fail_json(msg="start requires state=present.")
        super()._validate_params()

    def _resolve_interface(self, interface):
        """Resolve interface names to the identifiers stored in Suricata rules."""
        name = interface.strip()
        rules = self.root_elt.findall("rule")
        assigned = self.pfsense.interfaces
        assigned = list(assigned) if assigned is not None else []
        identifiers = {entry.tag for entry in assigned}
        identifiers.update(rule.findtext("interface", "") for rule in rules)
        identifiers.discard("")
        if name in identifiers:
            return name

        folded = name.casefold()
        for matches in (
            {identifier for identifier in identifiers if identifier.casefold() == folded},
            {entry.tag for entry in assigned if name and any(entry.findtext(key, "").strip().casefold() == folded for key in ("descr", "if"))},
            {rule.findtext("interface") for rule in rules if rule.findtext("interface") and name and rule.findtext("descr", "").strip().casefold() == folded},
        ):
            if len(matches) > 1:
                self.module.fail_json(
                    msg="Interface name {0!r} is ambiguous. Use one of these interface identifiers: {1}.".format(name, ", ".join(sorted(matches)))
                )
            if matches:
                return matches.pop()

        if not re.fullmatch(r"[a-zA-Z0-9_]+", name):
            self.module.fail_json(msg="The field 'interface' contains invalid characters.")
        return name

    ##############################
    # XML processing
    #
    def _get_params_to_remove(self):
        params = super()._get_params_to_remove()
        params.extend(name for name in ITEM_LIST_OPTIONS if self.params.get(name) == [])
        if self.params.get("suppresslistname") == "":
            params.append("suppresslistname")
        return params

    def _copy_and_add_target(self):
        """create the XML target_elt"""
        self.obj.setdefault("descr", "")
        super()._copy_and_add_target()

    def _create_target(self):
        """create the XML target_elt"""
        this_elt = self.pfsense.new_element("rule")
        return this_elt

    def _find_target(self, search_key="interface"):
        """find the XML target_elt"""
        result = [rule for rule in self.root_elt.findall("rule") if rule.findtext(search_key) == self.obj[search_key]]
        if len(result) == 1:
            return result[0]
        elif len(result) > 1:
            self.module.fail_json(msg="Found multiple interface rules for {0} {1}.".format(search_key, self.obj[search_key]))
        else:
            if search_key == "interface" and "uuid" in self.obj:
                return self._find_target(search_key="uuid")
            return None

    ##############################
    # run
    #
    def _add(self):
        if self.params.get("start"):
            saved_enable = self.target_elt.findtext("enable") if self.target_elt is not None else None
            if self.obj.get("enable", saved_enable) != "on":
                self.module.fail_json(msg="start requires an enabled Suricata interface. Set enable=true to enable it.")
        if "uuid" not in self.obj and (self.target_elt is None or not self.target_elt.findtext("uuid")):
            self.obj["uuid"] = self._generate_uuid()
        elif "uuid" in self.obj and self.target_elt is not None and self.obj["uuid"] != self.target_elt.findtext("uuid"):
            if self._find_target(search_key="uuid") is not None:
                self.module.fail_json(msg=f"Suricata interface UUID {self.obj['uuid']} is already in use.")
        super()._add()

    def _generate_uuid(self):
        used = {rule.findtext("uuid") for rule in self.root_elt.findall("rule")}
        candidate = str(self.pfsense.php("require_once('/usr/local/pkg/suricata/suricata.inc'); echo json_encode(suricata_generate_id());"))
        if candidate not in used:
            return candidate
        # The PHP generator sees the saved config. A batch can have staged UUIDs as well.
        available = [str(uuid) for uuid in range(1, 65536) if str(uuid) not in used]
        if not available:
            self.module.fail_json(msg="No available Suricata interface UUIDs.")
        return random.choice(available)

    def _run_post(self):
        if self.result["changed"]:
            # pfSense's XML parser discards empty elements in rule lists.
            for rule in self.root_elt.findall("rule"):
                if len(rule) == 0 and not rule.attrib and not (rule.text or "").strip(" \t\r\n"):
                    self.root_elt.remove(rule)

        after = self.diff["after"]
        if after:
            interface = after["interface"]
            self.result["interface"] = interface
            self.result["interface_dev"] = self.pfsense.get_interface_port(interface) if self.pfsense.interfaces is not None else None
            self.result["uuid"] = after["uuid"]

        for side in ("before", "after"):
            if self.diff[side].get("configpassthru"):
                self.diff[side] = dict(self.diff[side], configpassthru=REDACTED_CONFIG)

    def needs_rule_rebuild(self):
        before, after = self.diff["before"], self.diff["after"]
        return after.get("enable") == "on" and any(before.get(name) != after.get(name) for name in RULE_BUILD_OPTIONS)

    def _update(self):
        """Regenerate Suricata configuration and rebuild rules when needed."""
        rc, stdout, stderr = sync_suricata(self.pfsense, self.needs_rule_rebuild())
        if self.params.get("start"):
            if rc:
                self.module.fail_json(msg="Unable to sync the Suricata package configuration.", changed=True, stdout=stdout, stderr=stderr, rc=rc)
            self.ensure_started()
        return rc, stdout, stderr

    def ensure_started(self, changed=False):
        interface, uuid = self.result["interface"], self.result["uuid"]
        if not re.fullmatch(r"[a-zA-Z0-9_]+", interface) or not re.fullmatch(r"[0-9]+", uuid):
            self.module.fail_json(msg="Starting Suricata requires a valid interface identifier and numeric UUID.", changed=changed or self.result["changed"])
        php = f"$interface = '{interface}';\n$uuid = '{uuid}';\n"
        php += """
require_once('/usr/local/pkg/suricata/suricata.inc');
$device = get_real_interface($interface);
if (!$device) {
    echo json_encode(['error' => 'The Suricata interface has no assigned device.']);
    return;
}
if (suricata_is_running($uuid, $device)) {
    echo json_encode(['changed' => false]);
    return;
}
"""
        if self.module.check_mode:
            php += "echo json_encode(['changed' => true]);"
        else:
            php += SURICATA_START_PHP
        status = self.pfsense.php(php)
        if status.get("changed"):
            self.result["changed"] = True
            self.result["commands"].append("start suricata_interface {0}".format(self._get_obj_name()))
        if status.get("error"):
            self.module.fail_json(msg=status["error"], changed=changed or self.result["changed"])

    def commit_changes(self):
        if self.params.get("start"):
            if self.module.check_mode:
                self.ensure_started()
            elif not self.result["changed"]:
                # A process-only change has no configuration to write.
                self.ensure_started()
                self.module.exit_json(stdout="", stderr="", **self.result)
        super().commit_changes()

    ##############################
    # Logging
    #
    def _log_fields(self, before=None):
        """generate pseudo-CLI command fields parameters to create an obj"""
        values = ""
        after = self.diff["after"]
        if before is not None:
            values += self.format_updated_cli_field(after, before, "interface", add_comma=False)
        for name in SURICATA_INTERFACE_ARGUMENT_SPEC:
            if name in ("state", "interface", "start") or self.params.get(name) is None:
                continue
            field = "def_DNP3_PORTS" if name == "def_dnp3_ports" else name
            if before is not None and before.get(field) == after.get(field):
                continue
            params = self.params
            if name == "configpassthru":
                params = {name: REDACTED_CONFIG}
            values += self.format_cli_field(params, name, add_comma=before is None or bool(values))
        return values
