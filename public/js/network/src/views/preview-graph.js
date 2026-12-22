// Standalone renderer for the server's removal Preview, not the map store.
import cytoscape from 'cytoscape';
import cytoscapeDagre from 'cytoscape-dagre';

cytoscape.use(cytoscapeDagre);

const neutral = '#94a3b8', changed = '#facc15', removed = '#f87171', reserve = '#f9a8d4';
const nodeStates = { retained: ['retainedNode', neutral], changed: ['changedNode', changed], removed: ['removedNode', removed, '×'] };
const edgeStates = { retained: ['retainedEdge', neutral], removed: ['removedEdge', removed, '×'],
    'reserve-removed': ['reserveRemovedEdge', reserve, '×'] };
const edgeColor = color => ({ 'line-color': color, 'target-arrow-color': color });
const crossing = color => ({ ...edgeColor(color), label: '×', color, 'font-weight': 'bold', 'font-size': 28,
    'text-background-color': '#0f172a', 'text-background-opacity': 1 });
const style = [
    { selector: 'node', style: { width: 32, height: 32, 'background-color': '#1e293b', 'border-width': 3,
        'border-color': neutral, label: 'data(label)', color: '#f8fafc', 'font-size': 15,
        'text-valign': 'bottom', 'text-margin-y': 6, 'text-wrap': 'ellipsis', 'text-max-width': 126 } },
    { selector: 'node.changed', style: { 'border-color': changed, 'background-color': '#4b3e10' } },
    { selector: 'node.removed', style: { 'border-color': removed, 'background-color': '#451a22' } },
    { selector: 'edge', style: { ...edgeColor(neutral), width: 2, 'curve-style': 'bezier', 'target-arrow-shape': 'triangle' } },
    { selector: 'edge.removed', style: { ...crossing(removed), width: 3 } },
    { selector: 'edge.reserve-removed', style: { ...crossing(reserve), width: 3, 'line-style': 'dashed' } },
];

export function mount(container, graph, copy, onFailure) {
    const title = document.createElement('h3');
    title.textContent = copy[graph.kind === 'remove-link' ? 'removeLinkTitle' : 'removeReserveTitle'];
    const plot = document.createElement('div');
    plot.className = 'rebuild-graph-plot';
    const canvas = document.createElement('div');
    canvas.className = 'rebuild-graph-canvas';
    plot.append(canvas);
    const legend = document.createElement('ul');
    legend.className = 'rebuild-graph-legend';
    const names = new Map(graph.nodes.map((node, i) => [node.id, { id: `n${i}`, label: node.label }]));
    const describe = ([key]) => copy[key];
    plot.setAttribute('role', 'img');
    plot.setAttribute('aria-label', [...graph.nodes.map(node => `${node.label} (${describe(nodeStates[node.state])})`),
        ...graph.edges.map(edge => `${names.get(edge.source).label} → ${names.get(edge.target).label} (${describe(edgeStates[edge.state])})`)].join('; '));
    for (const [rows, states, kind] of [[graph.nodes, nodeStates, 'node'], [graph.edges, edgeStates, 'edge']]) {
        const used = new Set(rows.map(row => row.state));
        for (const [state, [key, color, mark]] of Object.entries(states)) {
            if (!used.has(state)) continue;
            const item = document.createElement('li');
            const icon = document.createElement('span');
            icon.className = `rebuild-graph-icon ${kind} ${state}`;
            icon.style.color = color;
            icon.setAttribute('aria-hidden', 'true');
            icon.textContent = mark || '';
            item.append(icon, copy[key]);
            legend.append(item);
        }
    }
    container.append(title, plot, legend);
    const elements = [
        ...graph.nodes.map(node => ({ group: 'nodes', data: names.get(node.id), classes: node.state })),
        ...graph.edges.map((edge, i) => ({ group: 'edges', classes: edge.state,
            data: { id: `e${i}`, source: names.get(edge.source).id, target: names.get(edge.target).id } })),
    ];
    const layout = { name: 'dagre', rankDir: 'LR', rankSep: 144, nodeSep: 55, padding: 18, nodeDimensionsIncludeLabels: true };
    let cy, observer;
    const destroy = () => {
        observer?.disconnect();
        cy?.destroy();
    };
    try {
        // Own the instance before running layout so a layout error can still dispose it.
        cy = cytoscape({ container: canvas, style, elements, layout: { name: 'preset' },
            autoungrabify: true, autounselectify: true, userPanningEnabled: false, userZoomingEnabled: false });
        const marks = cy.nodes('.removed').map(node => {
            const cross = document.createElement('span');
            cross.className = 'rebuild-graph-node-cross';
            cross.textContent = '×';
            cross.setAttribute('aria-hidden', 'true');
            plot.append(cross);
            return { node, cross };
        });
        const updateCrosses = () => {
            for (const { node, cross } of marks) {
                const { x, y } = node.renderedPosition();
                cross.style.left = `${x}px`;
                cross.style.top = `${y}px`;
                cross.style.fontSize = `${Math.min(34, node.renderedWidth())}px`;
            }
        };
        cy.layout(layout).run();
        updateCrosses();
        observer = new ResizeObserver(() => {
            try {
                if (!plot.clientWidth || !plot.clientHeight) return;
                cy.resize();
                cy.fit(cy.elements(), layout.padding);
                updateCrosses();
            } catch (_) { onFailure(); }
        });
        observer.observe(plot);
        return destroy;
    } catch (error) {
        destroy();
        throw error;
    }
}
