#!/usr/bin/python
# Copyright (c) 2026, Orion Poplawski <orion@nwra.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_suricata_aggregate
short_description: Manage pfSense Suricata interfaces and suppression lists together
description:
  - Apply all requested interface and suppression-list changes in one pfSense configuration write and one Suricata package sync.
  - Requested interface starts run after configuration is saved and synced.
version_added: "0.1.0"
author: Orion Poplawski (@opoplawski)
requirements:
  - The Suricata package must be installed on pfSense.
extends_documentation_fragment:
  - pfsensible.suricata.suricata_interface.aggregate
options:
  suppression_lists:
    description:
      - Suppression lists to manage. Each name may appear once.
      - Omitted lists and options retain their existing settings.
    type: list
    elements: dict
    default: []
    suboptions:
      name:
        description: Name of the suppression list. Supports ASCII letters, digits, and underscores.
        type: str
        required: true
      descr:
        description: Description of the suppression list. Set to an empty string to clear it.
        type: str
      rules:
        description:
          - Full contents of the suppression list, with one rule per line. Line endings are normalized to CRLF.
          - Set to an empty string to clear the rules.
        type: str
      state:
        description: Whether the suppression list should exist.
        type: str
        choices: [present, absent]
        default: present
attributes:
  check_mode:
    description: Predict configuration and startup changes without applying them.
    support: full
  diff_mode:
    description: Show before and after values for changed entries.
    support: full
seealso:
  - module: pfsensible.suricata.pfsense_suricata_interface
  - module: pfsensible.suricata.pfsense_suricata_suppress
"""

EXAMPLES = r"""
- name: Configure the LAN interface and its suppression list
  pfsensible.suricata.pfsense_suricata_aggregate:
    suppression_lists:
      - name: lan_suppression
        descr: LAN alert suppression list
    interfaces:
      - interface: lan
        descr: LAN
        enable: true
        suppresslistname: lan_suppression
        start: true
"""

RETURN = r"""
interfaces:
  description: Metadata for each requested present interface, in input order.
  returned: always
  type: list
  elements: dict
  contains:
    descr:
      description: Description stored in the Suricata interface entry.
      type: str
      returned: always
    interface:
      description: Resolved pfSense interface identifier.
      type: str
      returned: always
    interface_dev:
      description: Assigned pfSense interface device.
      type: str
      returned: always
    uuid:
      description: UUID of the Suricata interface entry.
      type: str
      returned: always
commands:
  description: Pseudo-CLI commands for the requested changes.
  returned: always
  type: list
  elements: str
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.core.plugins.module_utils.pfsense import PFSenseModule
from ansible_collections.pfsensible.suricata.plugins.module_utils.suricata_interface import (
    PFSenseSuricataInterfaceModule,
    SURICATA_INTERFACE_ARGUMENT_SPEC,
    sync_suricata,
)
from ansible_collections.pfsensible.suricata.plugins.module_utils.suricata_suppress import (
    PFSenseSuricataSuppressModule,
    SURICATA_SUPPRESS_ARGUMENT_SPEC,
)


def main():
    module = AnsibleModule(
        argument_spec=dict(
            interfaces=dict(type="list", elements="dict", default=[], options=SURICATA_INTERFACE_ARGUMENT_SPEC),
            suppression_lists=dict(type="list", elements="dict", default=[], options=SURICATA_SUPPRESS_ARGUMENT_SPEC),
        ),
        supports_check_mode=True,
    )
    interfaces = module.params["interfaces"] or []
    suppression_lists = module.params["suppression_lists"] or []
    result = dict(changed=False, commands=[], interfaces=[], stdout="", stderr="")
    if not interfaces and not suppression_lists:
        module.exit_json(**result)

    pfsense = PFSenseModule(module)
    entries = []
    names = set()
    for params in suppression_lists:
        name = params["name"]
        if name in names:
            module.fail_json(msg=f"Duplicate Suricata suppression list {name!r}.")
        names.add(name)
        entry = PFSenseSuricataSuppressModule(module, pfsense)
        entry.argument_spec = SURICATA_SUPPRESS_ARGUMENT_SPEC
        entry.run(params)
        entries.append(entry)

    interface_entries = []
    seen_interfaces = set()
    for params in interfaces:
        entry = PFSenseSuricataInterfaceModule(module, pfsense)
        entry.argument_spec = SURICATA_INTERFACE_ARGUMENT_SPEC
        entry.run(params)
        identifiers = {entry.obj["interface"], entry.diff["before"].get("interface", entry.obj["interface"])}
        if seen_interfaces.intersection(identifiers):
            module.fail_json(msg=f"Duplicate Suricata interface {params['interface']!r}.")
        seen_interfaces.update(identifiers)
        interface_entries.append(entry)
        if entry.diff["after"]:
            result["interfaces"].append(
                dict(
                    descr=entry.diff["after"].get("descr") or "",
                    interface=entry.result["interface"],
                    interface_dev=entry.result["interface_dev"],
                    uuid=entry.result["uuid"],
                )
            )

    entries.extend(interface_entries)
    changed_entries = [entry for entry in entries if entry.result["changed"]]
    result["changed"] = bool(changed_entries)
    if module._diff and changed_entries:
        result["diff"] = [entry.diff for entry in changed_entries]
    if changed_entries and not module.check_mode:
        pfsense.write_config(descr="ansible pfsense_suricata_aggregate updated Suricata interfaces and suppression lists")
        rebuild = any(entry.needs_rule_rebuild() for entry in interface_entries)
        rc, result["stdout"], result["stderr"] = sync_suricata(pfsense, rebuild)
        if rc:
            module.fail_json(msg="Saved Suricata configuration but package sync failed.", rc=rc, **result)

    for entry in entries:
        if entry.params.get("start"):
            entry.ensure_started(changed=result["changed"])
        result["changed"] |= entry.result["changed"]
        result["commands"].extend(entry.result["commands"])

    module.exit_json(**result)


if __name__ == "__main__":
    main()
