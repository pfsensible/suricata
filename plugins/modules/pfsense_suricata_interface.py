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
  - Omitted options preserve their existing settings.
version_added: "0.1.0"
author: Orion Poplawski (@opoplawski)
requirements:
  - The Suricata package must be installed on pfSense.
extends_documentation_fragment:
  - pfsensible.suricata.suricata_interface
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

- name: Configure logging and rule categories on LAN
  pfsensible.suricata.pfsense_suricata_interface:
    interface: lan
    enable_http_log: false
    enable_eve_log: true
    alertsystemlog: true
    eve_output_type: syslog
    eve_systemlog_priority: notice
    rulesets:
      - emerging-dns.rules
      - emerging-web_client.rules
    rule_sid_off:
      - "1:2000001"
    suppresslistname: lan_suppression

- name: Enable and start Suricata on LAN
  pfsensible.suricata.pfsense_suricata_interface:
    interface: lan
    enable: true
    start: true
"""

RETURN = r"""
commands:
    description: the set of commands that would be pushed to the remote device (if pfSense had a CLI)
    returned: always
    type: list
    sample: ["create suricata_interface 'lan'"]
interface:
    description: The pfSense identifier of the Suricata interface.
    returned: when state is present
    type: str
    sample: lan
interface_dev:
    description: The device name of the assigned interface, or null when the interface is unassigned.
    returned: when state is present
    type: str
    sample: ix1
uuid:
    description: The UUID of the Suricata interface.
    returned: when state is present
    type: str
    sample: "39530"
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
