# Copyright: (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import base64
from pathlib import Path
from unittest.mock import Mock
from xml.etree import ElementTree

import pytest

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.community.internal_test_tools.tests.unit.plugins.modules.utils import (
    AnsibleExitJson,
    AnsibleFailJson,
    exit_json,
    fail_json,
    set_module_args,
)
from ansible_collections.pfsensible.core.plugins.module_utils import pfsense
from ansible_collections.pfsensible.suricata.plugins.modules import (
    pfsense_suricata_aggregate,
    pfsense_suricata_global,
    pfsense_suricata_interface,
    pfsense_suricata_suppress,
)


@pytest.fixture
def firewall(tmp_path, monkeypatch):
    config = tmp_path / "config.xml"
    config.write_bytes(Path(__file__).with_name("fixtures").joinpath("suricata.xml").read_bytes())
    original_init = pfsense.PFSenseModule.__init__
    native_writer = hasattr(pfsense.PFSenseModule, "DEBUG_FILE")
    apply = Mock(return_value=(0, "", ""))

    def init(helper, module):
        if native_writer:
            original_init(
                helper,
                module,
                config=str(config),
                config_lock=str(tmp_path / "config.lock"),
            )
        else:
            original_init(helper, module, config=str(config))
        helper.debug.close()
        helper.debug = Mock()

    def write_config(helper, descr):
        helper.tree.write(config, encoding="utf-8")

    if native_writer:
        monkeypatch.setattr(pfsense.PFSenseModule, "DEBUG_FILE", str(tmp_path / "debug"))
    else:
        # Older core releases open this fixed path during initialization.
        def open_config(path, *args, **kwargs):
            if path == "/tmp/pfsense.debug":
                path = tmp_path / "debug"
            return open(path, *args, **kwargs)

        monkeypatch.setattr(pfsense, "open", open_config, raising=False)

    monkeypatch.setattr(pfsense.PFSenseModule, "__init__", init)
    monkeypatch.setattr(pfsense.PFSenseModule, "write_config", write_config)
    monkeypatch.setattr(pfsense.PFSenseModule, "phpshell", apply)
    monkeypatch.setattr(pfsense.PFSenseModule, "php", Mock(return_value=39530))
    monkeypatch.setattr(AnsibleModule, "exit_json", exit_json)
    monkeypatch.setattr(AnsibleModule, "fail_json", fail_json)
    return config, apply


def invoke(module, **args):
    with set_module_args(args), pytest.raises(AnsibleExitJson) as result:
        module.main()
    return result.value.args[0]


def suricata_config(config):
    return ElementTree.parse(config).find("installedpackages/suricata")


def test_global_settings_partial_update(firewall):
    config, apply = firewall
    args = dict(log_to_systemlog=True)

    original = config.read_bytes()
    assert not invoke(pfsense_suricata_global)["changed"]
    assert config.read_bytes() == original
    apply.assert_not_called()

    assert invoke(pfsense_suricata_global, **args)["changed"]
    settings = suricata_config(config).find("config")
    assert settings.findtext("log_to_systemlog") == "on"
    assert settings.findtext("log_to_systemlog_facility") == "local1"
    assert not invoke(pfsense_suricata_global, **args)["changed"]
    apply.assert_called_once()
    assert "sync_suricata_package_config();" in apply.call_args.args[0]

    result = invoke(pfsense_suricata_global, log_to_systemlog=False)
    assert result["changed"]
    assert result["diff"]["after"]["log_to_systemlog"] == "off"
    assert "log_to_systemlog=False" in result["commands"][0]
    assert not invoke(pfsense_suricata_global, log_to_systemlog=False)["changed"]
    assert apply.call_count == 2


def test_global_rule_update_time(firewall):
    config, apply = firewall
    module = pfsense_suricata_global
    original = config.read_bytes()

    result = invoke(module, autoruleupdatetime="217", _ansible_check_mode=True)
    assert result["diff"]["after"]["autoruleupdatetime"] == "02:17"
    assert config.read_bytes() == original
    apply.assert_not_called()

    assert invoke(module, autoruleupdatetime="217")["changed"]
    assert suricata_config(config).findtext("config/autoruleupdatetime") == "02:17"
    assert not invoke(module, autoruleupdatetime="02:17")["changed"]

    before = config.read_bytes()
    with set_module_args(dict(autoruleupdatetime="24:00")), pytest.raises(AnsibleFailJson) as result:
        module.main()

    assert result.value.args[0]["msg"] == "autoruleupdatetime must be a valid 24-hour time (HH:MM)."
    assert config.read_bytes() == before
    apply.assert_called_once()


def test_global_settings_redact_maxmind_key(firewall):
    config, apply = firewall
    module = pfsense_suricata_global
    old_key = "previous-test'key"
    new_key = "replacement-test'key"
    redacted = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"

    result = invoke(module, maxmind_geoipdb_key=old_key)
    assert result["changed"]
    assert old_key not in repr(result)
    assert result["diff"]["after"]["maxmind_geoipdb_key"] == redacted
    assert suricata_config(config).findtext("config/maxmind_geoipdb_key") == old_key

    result = invoke(module, log_to_systemlog=True)
    assert old_key not in repr(result)
    for side in ("before", "after"):
        assert result["diff"][side]["maxmind_geoipdb_key"] == redacted
    assert result["diff"]["after"]["log_to_systemlog"] == "on"

    result = invoke(module, maxmind_geoipdb_key=new_key, _ansible_check_mode=True)
    assert result["changed"]
    for side in ("before", "after"):
        assert result["diff"][side]["maxmind_geoipdb_key"] == redacted
    assert f"maxmind_geoipdb_key='{redacted}'" in result["commands"][0]
    assert old_key not in repr(result)
    assert new_key not in repr(result)
    assert suricata_config(config).findtext("config/maxmind_geoipdb_key") == old_key
    assert apply.call_count == 2


def test_interface_create_and_update_by_uuid(firewall):
    config, apply = firewall
    module = pfsense_suricata_interface
    args = dict(interface="lan", descr="Local network", uuid=12345)

    assert invoke(module, **args)["changed"]
    rule = suricata_config(config).find("rule")
    assert rule.findtext("interface") == "lan"
    assert rule.findtext("descr") == "Local network"
    assert rule.findtext("uuid") == "12345"
    original = config.read_bytes()
    assert not invoke(module, interface="lan")["changed"]
    assert config.read_bytes() == original
    apply.assert_called_once()

    result = invoke(module, interface="opt1", uuid=12345)
    assert result["changed"]
    assert "descr=" not in result["commands"][0]
    rules = suricata_config(config).findall("rule")
    assert [rule.findtext("interface") for rule in rules] == ["opt1"]
    assert rules[0].findtext("uuid") == "12345"
    assert rules[0].findtext("descr") == "Local network"

    assert invoke(module, interface="opt1", descr="")["changed"]
    assert suricata_config(config).findtext("rule/descr") == ""
    assert not invoke(module, interface="opt1", descr="")["changed"]
    assert invoke(module, interface="opt1", state="absent")["changed"]
    assert suricata_config(config).find("rule") is None


def test_interface_check_mode(firewall):
    config, apply = firewall
    before = config.read_bytes()

    result = invoke(
        pfsense_suricata_interface,
        interface="lan",
        descr="Local network",
        uuid=12345,
        _ansible_check_mode=True,
    )

    assert result["changed"]
    assert result["diff"]["after"]["interface"] == "lan"
    assert config.read_bytes() == before
    apply.assert_not_called()


def test_interface_start_without_configuration_changes(firewall):
    config, apply = firewall
    module = pfsense_suricata_interface
    invoke(module, interface="lan", uuid=12345, enable=True)
    before = config.read_bytes()
    apply.reset_mock()
    php = pfsense.PFSenseModule.php
    php.side_effect = [{"changed": True}, {"changed": True}, {"changed": False}]

    result = invoke(module, interface="lan", start=True, _ansible_check_mode=True)
    assert result["changed"]
    assert result["commands"] == ["start suricata_interface 'lan'"]
    assert "suricata_is_running(" in php.call_args.args[0]
    assert "suricata_start(" not in php.call_args.args[0]

    result = invoke(module, interface="lan", start=True)
    assert result["changed"]
    assert result["commands"] == ["start suricata_interface 'lan'"]
    assert "suricata_start(" in php.call_args.args[0]
    assert not invoke(module, interface="lan", start=True)["changed"]
    assert config.read_bytes() == before
    apply.assert_not_called()


def test_interface_saves_enabled_configuration_before_starting(firewall):
    config, apply = firewall

    def start(php):
        rule = suricata_config(config).find("rule")
        assert rule.findtext("interface") == "lan"
        assert rule.findtext("enable") == "on"
        assert rule.find("start") is None
        assert "suricata_start(" in php
        apply.assert_called_once()
        return {"changed": True}

    pfsense.PFSenseModule.php.side_effect = start
    result = invoke(pfsense_suricata_interface, interface="lan", uuid=12345, enable=True, start=True)
    assert result["changed"]
    assert result["commands"][-1] == "start suricata_interface 'lan'"


@pytest.mark.parametrize(
    ("params", "message"),
    [
        ({"state": "absent"}, "start requires state=present."),
        ({"enable": False}, "start requires an enabled Suricata interface. Set enable=true to enable it."),
    ],
)
def test_interface_start_rejects_incompatible_settings(firewall, params, message):
    config, apply = firewall
    before = config.read_bytes()
    with set_module_args(dict(interface="lan", start=True, **params)), pytest.raises(AnsibleFailJson) as result:
        pfsense_suricata_interface.main()

    assert result.value.args[0]["msg"] == message
    pfsense.PFSenseModule.php.assert_not_called()
    assert config.read_bytes() == before
    apply.assert_not_called()


def test_interface_resolves_existing_entry_by_name(firewall):
    config, apply = firewall
    tree = ElementTree.parse(config)
    interfaces = ElementTree.SubElement(tree.getroot(), "interfaces")
    assigned = ElementTree.SubElement(interfaces, "opt1")
    ElementTree.SubElement(assigned, "descr").text = "Guest network"
    ElementTree.SubElement(assigned, "if").text = "ix0.20"
    suricata = tree.find("installedpackages/suricata")
    rule = ElementTree.SubElement(suricata, "rule")
    ElementTree.SubElement(rule, "interface").text = "opt1"
    ElementTree.SubElement(rule, "descr").text = "DMZ"
    ElementTree.SubElement(rule, "uuid").text = "12345"
    tree.write(config)
    original = config.read_bytes()

    module = pfsense_suricata_interface
    for name in ("opt1", "OPT1", "Guest Network", "ix0.20", "DMZ"):
        result = invoke(module, interface=name, _ansible_check_mode=True)
        assert not result["changed"]
        assert (result["interface"], result["interface_dev"], result["uuid"]) == ("opt1", "ix0.20", "12345")
    assert config.read_bytes() == original
    apply.assert_not_called()

    result = invoke(module, interface="DMZ", enable_eve_log=True)
    assert result["changed"]
    assert result["diff"]["before"]["uuid"] == "12345"
    rules = suricata_config(config).findall("rule")
    assert [rule.findtext("interface") for rule in rules] == ["opt1"]
    assert rules[0].findtext("enable_eve_log") == "on"

    result = invoke(module, interface="Guest Network", state="absent", _ansible_check_mode=True)
    assert result["changed"]
    assert result["diff"]["before"]["interface"] == "opt1"
    assert len(suricata_config(config).findall("rule")) == 1
    apply.assert_called_once()


@pytest.mark.parametrize("existing_rule", (False, True))
def test_interface_allocates_missing_uuid(firewall, existing_rule):
    config, apply = firewall
    tree = ElementTree.parse(config)
    suricata = tree.find("installedpackages/suricata")
    ElementTree.SubElement(suricata, "rule")
    if existing_rule:
        rule = ElementTree.SubElement(suricata, "rule")
        ElementTree.SubElement(rule, "interface").text = "lan"
    tree.write(config)
    original = config.read_bytes()

    module = pfsense_suricata_interface
    result = invoke(module, interface="lan", _ansible_check_mode=True)
    assert result["changed"]
    assert result["uuid"] == "39530"
    assert config.read_bytes() == original
    apply.assert_not_called()

    result = invoke(module, interface="lan")
    assert result["changed"]
    rules = suricata_config(config).findall("rule")
    assert [rule.findtext("interface") for rule in rules] == ["lan"]
    assert result["uuid"] == rules[0].findtext("uuid") == "39530"
    result = invoke(module, interface="lan")
    assert not result["changed"]
    assert result["uuid"] == "39530"
    assert pfsense.PFSenseModule.php.call_count == 2
    apply.assert_called_once()


def test_interface_rejects_ambiguous_suricata_description(firewall):
    config, apply = firewall
    tree = ElementTree.parse(config)
    suricata = tree.find("installedpackages/suricata")
    for name in ("opt1", "opt2"):
        rule = ElementTree.SubElement(suricata, "rule")
        ElementTree.SubElement(rule, "interface").text = name
        ElementTree.SubElement(rule, "descr").text = "DMZ"
    tree.write(config)
    original = config.read_bytes()

    with set_module_args(dict(interface="DMZ")), pytest.raises(AnsibleFailJson) as result:
        pfsense_suricata_interface.main()

    assert result.value.args[0]["msg"] == "Interface name 'DMZ' is ambiguous. Use one of these interface identifiers: opt1, opt2."
    assert config.read_bytes() == original
    apply.assert_not_called()


def test_interface_settings_round_trip(firewall):
    config, apply = firewall
    module = pfsense_suricata_interface
    settings = dict(
        interface="lan",
        enable="on",
        enable_http_log="off",
        enable_eve_log=True,
        eve_output_type="syslog",
        eve_systemlog_priority="notice",
        dns_state_memcap="524288",
        host_memcap=33554432,
        reassembly_memcap=134217728,
        max_pcap_log_files=12,
        rulesets=["emerging-dns.rules", "emerging-web_client.rules"],
        rule_sid_off="1:2000001||1:2000002",
        smtp_parser_compute_body_md5=True,
        suppresslistname="lan_suppression",
    )
    expected = dict(
        enable_http_log="off",
        enable_eve_log="on",
        eve_output_type="syslog",
        eve_systemlog_priority="notice",
        dns_state_memcap="524288",
        host_memcap="33554432",
        reassembly_memcap="134217728",
        max_pcap_log_files="12",
        rulesets="emerging-dns.rules||emerging-web_client.rules",
        rule_sid_off="1:2000001||1:2000002",
        smtp_parser_compute_body_md5="on",
        suppresslistname="lan_suppression",
    )

    result = invoke(module, **settings)
    assert result["changed"]
    rule = suricata_config(config).find("rule")
    assert {key: rule.findtext(key) for key in expected} == expected
    assert {key: result["diff"]["after"][key] for key in expected} == expected
    assert "$rebuild_rules = true;" in apply.call_args.args[0]

    original = config.read_bytes()
    alternate_settings = {**settings, "rulesets": expected["rulesets"], "rule_sid_off": ["1:2000001", "1:2000002"]}
    assert not invoke(module, **alternate_settings)["changed"]
    assert not invoke(module, interface="lan")["changed"]
    assert config.read_bytes() == original
    apply.assert_called_once()

    changes = dict(interface="lan", enable_eve_log=False, rule_sid_off=[], suppresslistname="")
    result = invoke(module, **changes, _ansible_check_mode=True)
    assert result["changed"]
    assert result["diff"]["before"]["enable_eve_log"] == "on"
    assert result["diff"]["after"]["enable_eve_log"] == "off"
    assert result["diff"]["after"]["rulesets"] == expected["rulesets"]
    assert "suppresslistname=" in result["commands"][0]
    assert config.read_bytes() == original
    apply.assert_called_once()

    assert invoke(module, **changes)["changed"]
    rule = suricata_config(config).find("rule")
    assert rule.findtext("enable_eve_log") == "off"
    assert rule.findtext("rule_sid_off") == ""
    assert rule.find("suppresslistname") is None
    assert not invoke(module, **changes)["changed"]


def test_interface_settings_use_package_xml_formats(firewall):
    config, apply = firewall
    module = pfsense_suricata_interface
    args = dict(
        interface="lan",
        configpassthru="# Local interface config\r\n",
        eve_log_ethernet=True,
        eve_log_tls_extended_fields=["subject", "issuer"],
        eve_output_socket="/var/run/eve.sock",
        def_dnp3_ports="dnp3_ports",
        iplist_files=["reputation.list"],
        libhtp_policy=[
            dict(
                name="default",
                bind_to="all",
                personality="IDS",
                request_body_limit=4096,
                response_body_limit=0,
                meta_field_limit=18432,
                double_decode_path=False,
                double_decode_query=False,
                uri_include_all=True,
            )
        ],
    )
    result = invoke(module, **args)
    assert result["changed"]
    rule = suricata_config(config).find("rule")
    assert base64.b64decode(rule.findtext("configpassthru")).decode() == "# Local interface config\n"
    assert result["diff"]["after"]["configpassthru"] == "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
    assert "# Local interface config" not in repr(result)
    assert rule.findtext("eve_log_ethernet") == "yes"
    assert rule.findtext("eve_log_tls_extended_fields") == "subject, issuer"
    assert base64.b64decode(rule.findtext("eve_output_socket")).decode() == args["eve_output_socket"]
    assert rule.findtext("def_DNP3_PORTS") == "dnp3_ports"
    assert rule.findtext("iplist_files/item") == "reputation.list"
    assert rule.findtext("libhtp_policy/item/response-body-limit") == "0"
    assert rule.findtext("libhtp_policy/item/double-decode-path") == "no"
    assert rule.findtext("libhtp_policy/item/uri-include-all") == "yes"
    assert not invoke(module, **args)["changed"]
    apply.assert_called_once()

    assert invoke(module, interface="lan", iplist_files=[])["changed"]
    rule = suricata_config(config).find("rule")
    assert rule.find("iplist_files") is None
    assert rule.findtext("libhtp_policy/item/name") == "default"
    assert not invoke(module, interface="lan", iplist_files=[])["changed"]


def test_suppression_list_lifecycle(firewall):
    config, apply = firewall
    module = pfsense_suricata_suppress
    name = "lan_suppression"
    rules = "# Local test rule\nsuppress gen_id 1, sig_id 1000001"
    stored_rules = "# Local test rule\r\nsuppress gen_id 1, sig_id 1000001"

    result = invoke(module, name=name, descr="Local exceptions", rules=rules)
    assert result["changed"]
    assert result["diff"]["after"]["rules"] == stored_rules
    item = suricata_config(config).find("suppress/item")
    assert item.findtext("name") == name
    assert base64.b64decode(item.findtext("suppresspassthru")).decode() == stored_rules
    original = config.read_bytes()
    assert not invoke(module, name=name)["changed"]
    assert config.read_bytes() == original
    apply.assert_called_once()

    result = invoke(module, name=name, rules="", _ansible_check_mode=True)
    assert result["changed"]
    assert result["diff"]["after"]["descr"] == "Local exceptions"
    assert "descr=" not in result["commands"][0]
    assert config.read_bytes() == original
    apply.assert_called_once()

    result = invoke(module, name=name, descr="")
    assert result["changed"]
    assert result["diff"]["before"]["rules"] == result["diff"]["after"]["rules"] == stored_rules
    assert "rules=" not in result["commands"][0]
    item = suricata_config(config).find("suppress/item")
    assert item.findtext("descr") == ""
    assert base64.b64decode(item.findtext("suppresspassthru")).decode() == stored_rules

    result = invoke(module, name=name, rules="")
    assert result["changed"]
    assert result["diff"]["before"]["rules"] == stored_rules
    assert result["diff"]["after"]["rules"] == ""
    assert suricata_config(config).findtext("suppress/item/suppresspassthru") == ""
    assert not invoke(module, name=name, rules="")["changed"]

    assert invoke(module, name=name, state="absent")["changed"]
    assert suricata_config(config).find("suppress/item") is None
    assert not invoke(module, name=name, state="absent")["changed"]
    assert apply.call_count == 4


@pytest.mark.parametrize("missing", ["suppress", "suricata"])
def test_first_suppression_list(firewall, missing):
    config, apply = firewall
    module = pfsense_suricata_suppress
    name = "lan_suppression"

    tree = ElementTree.parse(config)
    parent = tree.find("installedpackages")
    if missing == "suppress":
        parent = parent.find("suricata")
    parent.remove(parent.find(missing))
    tree.write(config)
    original = config.read_bytes()

    assert not invoke(module, name=name, state="absent")["changed"]
    preview = invoke(module, name=name, _ansible_check_mode=True)
    assert preview["changed"]
    assert config.read_bytes() == original
    apply.assert_not_called()

    result = invoke(module, name=name)
    assert result["changed"]
    assert result["diff"] == preview["diff"]
    assert suricata_config(config).findtext("suppress/item/name") == name
    assert not invoke(module, name=name)["changed"]
    apply.assert_called_once()


def test_suppression_list_requires_installed_package(firewall):
    config, apply = firewall
    tree = ElementTree.parse(config)
    tree.getroot().remove(tree.find("installedpackages"))
    tree.write(config)
    original = config.read_bytes()

    with set_module_args(dict(name="lan_suppression")), pytest.raises(AnsibleFailJson) as result:
        pfsense_suricata_suppress.main()

    assert "Are you sure" in result.value.args[0]["msg"]
    assert config.read_bytes() == original
    apply.assert_not_called()


def test_suppression_rule_line_endings(firewall):
    config, apply = firewall
    module = pfsense_suricata_suppress
    name = "newline_test"
    lines = ["# Local test rule", "suppress gen_id 1, sig_id 1000001", ""]
    expected = "\r\n".join(lines)

    result = invoke(module, name=name, rules=expected)
    assert result["changed"]
    assert result["diff"]["after"]["rules"] == expected
    assert base64.b64decode(suricata_config(config).findtext("suppress/item/suppresspassthru")) == expected.encode("utf-8")
    original = config.read_bytes()

    for rules in ("\n".join(lines), "\r".join(lines), lines[0] + "\r\n" + lines[1] + "\n", expected):
        assert not invoke(module, name=name, rules=rules)["changed"]
        assert config.read_bytes() == original
    apply.assert_called_once()


def test_suppression_list_without_stored_rules(firewall):
    config, unused_apply = firewall
    tree = ElementTree.parse(config)
    parent = tree.find("installedpackages/suricata/suppress")
    item = ElementTree.SubElement(parent, "item")
    ElementTree.SubElement(item, "name").text = "legacy_list"
    tree.write(config)

    result = invoke(pfsense_suricata_suppress, name="legacy_list", descr="Updated description")
    assert result["changed"]
    assert "rules" not in result["diff"]["before"]
    assert "rules" not in result["diff"]["after"]
    assert suricata_config(config).find("suppress/item/suppresspassthru") is None


@pytest.mark.parametrize(
    ("module", "field"),
    [(pfsense_suricata_interface, "interface"), (pfsense_suricata_suppress, "name")],
)
def test_invalid_identifier(firewall, module, field):
    config, apply = firewall
    before = config.read_bytes()

    with (
        set_module_args({field: "invalid name"}),
        pytest.raises(AnsibleFailJson) as result,
    ):
        module.main()

    assert result.value.args[0]["msg"] == f"The field '{field}' contains invalid characters."
    assert config.read_bytes() == before
    apply.assert_not_called()


def test_aggregate_saves_and_syncs_once_before_starting(firewall, monkeypatch):
    config, apply = firewall
    original = config.read_bytes()
    write_config = pfsense.PFSenseModule.write_config
    writes = Mock()

    def save(helper, descr):
        writes()
        write_config(helper, descr)

    def php(command):
        if "suricata_generate_id()" in command:
            return 39530
        if "suricata_start(" not in command:
            return {"changed": True}
        saved = suricata_config(config)
        assert {rule.findtext("interface") for rule in saved.findall("rule")} == {"lan", "opt1"}
        assert saved.findtext("suppress/item/name") == "lan_suppression"
        apply.assert_called_once()
        return {"changed": True}

    monkeypatch.setattr(pfsense.PFSenseModule, "write_config", save)
    pfsense.PFSenseModule.php.side_effect = php
    module = pfsense_suricata_aggregate
    args = dict(
        suppression_lists=[dict(name="lan_suppression", rules="# Test list\n")],
        interfaces=[
            dict(interface="lan", descr="LAN", enable=True, suppresslistname="lan_suppression", start=True),
            dict(interface="opt1", enable=True, configpassthru="# Secret setting\n", start=True),
        ],
        _ansible_diff=True,
    )
    preview = invoke(module, **args, _ansible_check_mode=True)
    assert preview["changed"]
    assert config.read_bytes() == original
    writes.assert_not_called()
    apply.assert_not_called()

    result = invoke(module, **args)
    assert result["changed"]
    assert result["interfaces"][0]["descr"] == "LAN"
    assert [item["interface"] for item in result["interfaces"]] == ["lan", "opt1"]
    assert len({item["uuid"] for item in result["interfaces"]}) == 2
    assert len(result["diff"]) == 3
    assert result["diff"][2]["after"]["configpassthru"] == "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
    assert result["commands"][-1] == "start suricata_interface 'opt1'"
    writes.assert_called_once()
    apply.assert_called_once()
    assert "$rebuild_rules = true;" in apply.call_args.args[0]

    pfsense.PFSenseModule.php.side_effect = lambda command: {"changed": False}
    unchanged = invoke(module, **args)
    assert not unchanged["changed"]
    assert unchanged["interfaces"] == result["interfaces"]
    writes.assert_called_once()
    apply.assert_called_once()


def test_aggregate_rejects_duplicate_resolved_interfaces(firewall):
    config, apply = firewall
    original = config.read_bytes()
    args = dict(
        interfaces=[dict(interface="lan"), dict(interface="LAN")],
        suppression_lists=[dict(name="test_list")],
    )
    with set_module_args(args), pytest.raises(AnsibleFailJson) as failure:
        pfsense_suricata_aggregate.main()

    assert "Duplicate Suricata interface" in failure.value.args[0]["msg"]
    assert config.read_bytes() == original
    apply.assert_not_called()


def test_aggregate_stale_snapshot_skips_sync_and_start(firewall, monkeypatch):
    config, apply = firewall
    original = config.read_bytes()

    def reject_write(helper, descr):
        helper.module.fail_json(msg="Configuration changed since this module read it", changed=False)

    monkeypatch.setattr(pfsense.PFSenseModule, "write_config", reject_write)
    args = dict(
        interfaces=[dict(interface="lan", uuid=12345, enable=True, start=True)],
        suppression_lists=[dict(name="test_list")],
    )
    with set_module_args(args), pytest.raises(AnsibleFailJson) as failure:
        pfsense_suricata_aggregate.main()

    assert not failure.value.args[0]["changed"]
    assert config.read_bytes() == original
    apply.assert_not_called()
    pfsense.PFSenseModule.php.assert_not_called()
