#!/usr/bin/python
# -*- coding: utf-8 -*-

# Copyright: (c) 2020, Orion Poplawski <orion@nwra.com>
# Copyright: (c) 2019, Frederic Bor <frederic.bor@wanadoo.fr>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pfsense_suricata_interface
short_description: Manage pfSense Suricata interface entries
description:
  - Manages interface entries in the Suricata package configuration.
version_added: "0.1.0"
author: Orion Poplawski (@opoplawski)
requirements:
  - The Suricata package must be installed on pfSense.
options:
  interface:
    description:
      - pfSense interface identifier, such as C(lan) or C(opt1).
      - Supports ASCII letters, digits, and underscores.
    required: true
    type: str
  descr:
    description:
      - Description to store on the Suricata interface entry.
      - Omit this option to preserve the existing description, or pass an empty string to clear it.
    type: str
  uuid:
    description:
      - Numeric UUID for the Suricata interface entry.
      - With I(state=present), the module looks up this UUID if no entry matches I(interface).
      - Supply a UUID for new entries that need one. Omitting this option leaves the UUID of an existing entry as-is.
    type: int
  state:
    description: Whether the Suricata interface entry should be present or absent.
    choices: ["present", "absent"]
    default: present
    type: str
"""

EXAMPLES = r"""
- name: Update the description of an existing LAN entry
  pfsensible.suricata.pfsense_suricata_interface:
    interface: lan
    descr: Office LAN

- name: Move an existing Suricata entry to an unused OPT1 interface
  pfsensible.suricata.pfsense_suricata_interface:
    interface: opt1
    uuid: 12345  # Replace with the UUID of the existing entry.
"""

RETURN = r"""
commands:
    description: the set of commands that would be pushed to the remote device (if pfSense had a CLI)
    returned: always
    type: list
    sample: ["create suricata_interface 'lan'"]
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.pfsensible.suricata.plugins.module_utils.suricata_interface import PFSenseSuricataInterfaceModule, SURICATA_INTERFACE_ARGUMENT_SPEC


def main():
    module = AnsibleModule(argument_spec=SURICATA_INTERFACE_ARGUMENT_SPEC, supports_check_mode=True)

    pfmodule = PFSenseSuricataInterfaceModule(module)
    pfmodule.run(module.params)
    pfmodule.commit_changes()


if __name__ == "__main__":
    main()
