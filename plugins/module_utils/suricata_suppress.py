# -*- coding: utf-8 -*-

# Copyright: (c) 2020, Orion Poplawski <orion@nwra.com>
# Copyright: (c) 2019, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type
import base64
import re
from ansible_collections.pfsensible.core.plugins.module_utils.module_base import PFSenseModuleBase
from ansible_collections.pfsensible.core.plugins.module_utils.pfsense import PFSenseModule

SURICATA_SUPPRESS_ARGUMENT_SPEC = dict(
    state=dict(default="present", choices=["present", "absent"]),
    name=dict(required=True, type="str"),
    descr=dict(type="str"),
    rules=dict(type="str"),
)


def _parse_rules(module, name, params, obj):
    # Match the line endings posted by the pfSense suppression editor.
    rules = params[name].replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
    obj[name] = base64.b64encode(rules.encode("utf-8")).decode("ascii")


class PFSenseSuricataSuppressModule(PFSenseModuleBase):
    """module managing pfsense suricata suppression lists"""

    @staticmethod
    def get_argument_spec():
        """return argument spec"""
        return SURICATA_SUPPRESS_ARGUMENT_SPEC

    ##############################
    # init
    #
    def __init__(self, module, pfsense=None):
        if pfsense is None:
            pfsense = PFSenseModule(module)
        root = "installedpackages/suricata/suppress"
        # Older core releases expect all intermediate XML elements to exist.
        if pfsense.root.find(root) is None:
            module.fail_json(msg="Unable to find suppression list XML configuration entry. Are you sure suricata is installed?")
        super().__init__(
            module,
            pfsense,
            name="pfsense_suricata_suppress",
            root=root,
            node="item",
            key="name",
            arg_route={"rules": {"parse": _parse_rules}},
            map_param=[("rules", "suppresspassthru")],
            create_default={"descr": "", "suppresspassthru": ""},
            update_php='require_once("suricata/suricata.inc");\nsync_suricata_package_config();',
        )

    ##############################
    # params processing
    #
    def _validate_params(self):
        if re.search(r"[^a-zA-Z0-9_]", self.params["name"]) is not None:
            self.module.fail_json(msg="The field 'name' contains invalid characters.")

    ##############################
    # XML processing
    #
    def _copy_and_add_target(self):
        super()._copy_and_add_target()
        self.diff["after"] = self.pfsense.element_to_dict(self.target_elt)

    @staticmethod
    def _decode_rules(config):
        decoded = config.copy()
        if "suppresspassthru" in decoded:
            decoded["rules"] = base64.b64decode(decoded.pop("suppresspassthru") or "").decode()
        return decoded

    ##############################
    # run
    #
    def _run_post(self):
        if self.params["state"] == "present":
            for side in ("before", "after"):
                self.diff[side] = self._decode_rules(self.diff[side])

    ##############################
    # Logging
    #
    def _log_fields(self, before=None):
        after = self._decode_rules(self.diff["after"])
        if before is None:
            return self.format_cli_field(after, "descr") + self.format_cli_field(after, "rules")
        before = self._decode_rules(before)
        values = self.format_updated_cli_field(after, before, "descr", add_comma=False)
        values += self.format_updated_cli_field(after, before, "rules", add_comma=bool(values))
        return values
