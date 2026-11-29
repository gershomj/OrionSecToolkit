"""Calculate IPv4/IPv6 subnet bounds."""
import ipaddress

# Direct script execution starts Python in tools/, not the checkout root.
if __package__ in (None, ''):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from orionsec.command import run_tool


def orion_cidr(orion_network, orion_address=None, *, orion_detail=False):
    orion_subnet = ipaddress.ip_network(orion_network, strict=False)
    orion_result = {'network': str(orion_subnet), 'version': orion_subnet.version,
            'addresses': orion_subnet.num_addresses, 'first': str(orion_subnet.network_address),
            'last': str(orion_subnet.broadcast_address),
            'contains': None if orion_address is None else ipaddress.ip_address(orion_address) in orion_subnet}
    if orion_detail:
        orion_skip_first = int(orion_subnet.num_addresses > 2)
        orion_skip_last = int(orion_skip_first and orion_subnet.version == 4)
        orion_result['detail'] = {'prefix_length': orion_subnet.prefixlen, 'netmask': str(orion_subnet.netmask),
                                  'first_usable': str(orion_subnet.network_address + orion_skip_first),
                                  'last_usable': str(orion_subnet.broadcast_address - orion_skip_last),
                                  'usable_addresses': orion_subnet.num_addresses - orion_skip_first - orion_skip_last}
    return orion_result, 0


ORION_SPEC = ('Calculate IPv4/IPv6 subnet bounds', orion_cidr,
              (('network', 'CIDR network', False), ('address', 'Address to check (optional)', True)))


def main(orion_argv=None):
    return run_tool('orion_cidr.py', ORION_SPEC, orion_argv)


if __name__ == '__main__':
    raise SystemExit(main())
