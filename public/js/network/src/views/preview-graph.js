// Standalone renderer for the server's Preview, not the map store.
import cytoscape from 'cytoscape';
import cytoscapeDagre from 'cytoscape-dagre';
import { h, svg } from '../ui/dom.js';
import { CARD_W, CARD_H, renderGraphCard, graphCurve } from './graph-card.js';
import { edgeLanes } from './edge-lanes.js';

cytoscape.use(cytoscapeDagre);

const nodeStates = { retained: ['retainedNode', '#94a3b8'], changed: ['changedNode', '#facc15'],
    removed: ['removedNode', '#f87171'], updated: ['updatedNode', '#94a3b8', '~'],
    restarting: ['restartingNode', '#facc15', '↻'], 'removed-restarting': ['removedRestartingNode', '#facc15', '×↻'] };
const edgeStates = { retained: ['retainedEdge', '#94a3b8'], removed: ['removedEdge', '#f87171', '×'],
    'reserve-removed': ['reserveRemovedEdge', '#f9a8d4', '×'], blocking: ['blockingEdge', '#fbbf24', '!'],
    added: ['addedEdge', '#4ade80', '+'], 'reserve-added': ['reserveAddedEdge', '#4ade80', '+'] };
const titles = { 'remove-node': 'removeNodeTitle', 'retire-node': 'retireNodeTitle', 'remove-link': 'removeLinkTitle',
    'remove-reserve': 'removeReserveTitle', apply: 'applyTitle', 'add-reserve': 'addReserveTitle' };
const PADDING = 16;

export function mount(container, graph, copy, onFailure) {
    const plot = h('div.rebuild-graph-plot', { role: 'img' });
    const viewport = h('div.rebuild-graph-viewport', { tabindex: '0' }, plot);
    const nodeRemoval = graph.kind === 'remove-node' || graph.kind === 'retire-node';
    const title = h('h3', null, copy[titles[graph.kind]]);
    const legend = h('ul.rebuild-graph-legend');
    const plane = h('div.rebuild-graph-plane');
    const lines = svg('svg', { class: 'rebuild-graph-lines', 'aria-hidden': 'true' });
    const nodes = new Map(graph.nodes.map((node, i) => [node.id, { ...node, key: `n${i}` }]));
    const edges = graph.edges.map((edge, i) => ({ ...edge, key: `e${i}` }));
    const laneByEdge = edgeLanes(edges);
    const labelOf = id => nodes.get(id).label;
    plot.setAttribute('aria-label', [...graph.nodes.map(node => `${node.label} (${copy[nodeStates[node.state][0]]}, ${copy.roles[node.role]}, ${copy.statuses[node.status]})`),
        ...edges.map(edge => `${labelOf(edge.source)} → ${labelOf(edge.target)} (${copy[edgeStates[edge.state][0]]})`)].join('; '));
    for (const [rows, states, kind] of [[graph.nodes, nodeStates, 'node'], [edges, edgeStates, 'edge']]) {
        const used = new Set(rows.map(row => row.state));
        for (const [state, [key, color, mark]] of Object.entries(states)) {
            if (!used.has(state)) continue;
            const icon = h(`span.rebuild-graph-icon.${kind}.${state}`, {
                style: { color }, 'aria-hidden': 'true',
            }, nodeRemoval && kind === 'node' && state === 'removed' ? '×' : mark);
            const listed = state === 'blocking' ? rows.filter(row => row.state === state).map(row => row.label).join(', ') : '';
            legend.append(h('li', null, icon, listed ? `${copy[key]}: ${listed}` : copy[key]));
        }
    }
    const visuals = new Map();
    const links = edges.map(edge => {
        const path = svg('path', { class: `nm-conn preview-${edge.state}` });
        lines.append(path);
        return { edge, path };
    });
    for (const row of links) {
        const mark = edgeStates[row.edge.state][2];
        if (!mark) continue;
        row.cross = svg('text', { class: `rebuild-graph-cross ${row.edge.state}` });
        row.cross.textContent = mark;
        lines.append(row.cross);
    }
    plane.append(lines);
    for (const node of nodes.values()) {
        const card = h('div', { title: node.label });
        renderGraphCard(card, { ...node, roleLabel: copy.roles[node.role] });
        card.classList.add(`preview-${node.state}`);
        if (nodeRemoval && node.state === 'removed') {
            card.append(h('span.rebuild-graph-node-cross', { 'aria-hidden': 'true' }, '×'));
        } else if (nodeStates[node.state][2]) {
            card.append(h('span.rebuild-graph-node-mark', { 'aria-hidden': 'true' }, nodeStates[node.state][2]));
        }
        visuals.set(node.key, card);
        plane.append(card);
    }
    plot.append(plane);
    container.append(title, viewport, legend);

    const elements = [
        ...Array.from(nodes.values(), ({ key }) => ({ group: 'nodes', data: { id: key } })),
        ...edges.map(edge => ({ group: 'edges', data: { id: edge.key,
            source: nodes.get(edge.source).key, target: nodes.get(edge.target).key } })),
    ];
    const bounds = new Map();
    function positions(vertical) {
        if (bounds.has(vertical)) return bounds.get(vertical);
        const cy = cytoscape({ headless: true, styleEnabled: true, elements, layout: { name: 'preset' },
            style: [{ selector: 'node', style: { width: CARD_W, height: CARD_H } }] });
        try {
            cy.layout({ name: 'dagre', rankDir: vertical ? 'TB' : 'LR', fit: false,
                rankSep: vertical ? 36 : 58, nodeSep: 22, edgeSep: 12 }).run();
            const points = cy.nodes().map(node => ({ key: node.id(), ...node.position() }));
            if (points.some(p => !Number.isFinite(p.x) || !Number.isFinite(p.y))) throw Error('Invalid Preview layout');
            const minX = Math.min(...points.map(p => p.x)), minY = Math.min(...points.map(p => p.y));
            const width = Math.ceil(Math.max(...points.map(p => p.x)) - minX + CARD_W + 2 * PADDING);
            const height = Math.ceil(Math.max(...points.map(p => p.y)) - minY + CARD_H + 2 * PADDING);
            const placed = new Map(points.map(p => [p.key, { x: p.x - minX + CARD_W / 2 + PADDING,
                y: p.y - minY + CARD_H / 2 + PADDING }]));
            const result = { width, height, placed };
            bounds.set(vertical, result);
            return result;
        } finally { cy.destroy(); }
    }
    function repaint() {
        const available = viewport.clientWidth;
        if (!available) return;
        const vertical = available < 620;
        const { width, height, placed } = positions(vertical);
        const scale = Math.min(1, Math.max(.8, (available - 2) / width));
        plot.style.width = `${Math.ceil(width * scale)}px`;
        plot.style.height = `${Math.ceil(height * scale)}px`;
        Object.assign(plane.style, { width: `${width}px`, height: `${height}px`, transform: `scale(${scale})` });
        for (const [key, card] of visuals) {
            const { x, y } = placed.get(key);
            card.style.transform = `translate(${x - CARD_W / 2}px,${y - CARD_H / 2}px)`;
        }
        const half = (vertical ? CARD_H : CARD_W) / 2;
        for (const { edge, path, cross } of links) {
            const { d, px, py } = graphCurve(placed.get(nodes.get(edge.source).key), placed.get(nodes.get(edge.target).key),
                half, half, 1, (laneByEdge.get(edge.id) || 0) * 14, vertical);
            path.setAttribute('d', d);
            if (cross) {
                cross.setAttribute('x', px);
                cross.setAttribute('y', py);
            }
        }
    }
    let observer;
    try {
        repaint();
        observer = new ResizeObserver(() => {
            try { repaint(); } catch (_) { onFailure(); }
        });
        observer.observe(viewport);
    } catch (error) {
        observer?.disconnect();
        throw error;
    }
    return () => observer.disconnect();
}
