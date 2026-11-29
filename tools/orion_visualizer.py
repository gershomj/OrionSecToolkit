"""Draw declared links from a local asset export."""
import json

# Direct script execution starts Python in tools/, not the checkout root.
if __package__ in (None, ''):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from orionsec.command import run_tool
from orionsec.inputs import _orion_load


def _orion_dot_label(orion_name):
    # Quote data, not DOT syntax. Render control characters as spaces.
    orion_printable = ''.join(orion_char if orion_char.isprintable() else ' ' for orion_char in orion_name)
    return json.dumps(orion_printable, ensure_ascii=False)


def orion_visualizer(orion_file, *, orion_detail=False):
    orion_inventory = _orion_load(orion_file)
    orion_nodes = sorted(orion_inventory)
    orion_edges, orion_unresolved = set(), set()
    for orion_id, orion_asset in orion_inventory.items():
        orion_links = orion_asset.get('links', [])
        if not isinstance(orion_links, list):
            raise ValueError('Expected links to be an array of asset IDs')
        for orion_peer in orion_links:
            if not isinstance(orion_peer, str) or not orion_peer.strip():
                raise ValueError('Expected nonempty asset IDs in links')
            (orion_edges if orion_peer in orion_inventory else orion_unresolved).add((orion_id, orion_peer))
    orion_ordered = sorted(orion_edges)
    orion_result = {'nodes': orion_nodes, 'edges': orion_ordered, 'unresolved_count': len(orion_unresolved)}
    if orion_detail:
        orion_ids = {orion_id: f'n{orion_index}' for orion_index, orion_id in enumerate(orion_nodes)}
        orion_dot = ['digraph Orion {']
        orion_dot.extend(f'  {orion_ids[orion_id]} [label={_orion_dot_label(orion_id)}];' for orion_id in orion_nodes)
        orion_dot.extend(f'  {orion_ids[orion_source]} -> {orion_ids[orion_target]};'
                         for orion_source, orion_target in orion_ordered)
        orion_result['detail'] = {'unresolved_links': sorted(orion_unresolved), 'dot': '\n'.join([*orion_dot, '}'])}
    return orion_result, 0


ORION_SPEC = ('Draw declared links from a local asset export', orion_visualizer,
              (('file', 'Asset topology export path', False),))


def main(orion_argv=None):
    return run_tool('orion_visualizer.py', ORION_SPEC, orion_argv)


if __name__ == '__main__':
    raise SystemExit(main())
