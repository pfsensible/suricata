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
