/** Screen-space renderers share one lane order for both directions of a node pair. */
export function edgeLanes(edges) {
    const pairs = new Map();
    for (const { id, source, target } of edges) {
        const key = JSON.stringify(source < target ? [source, target] : [target, source]);
        if (!pairs.has(key)) pairs.set(key, []);
        pairs.get(key).push(id);
    }
    const lanes = new Map();
    for (const ids of pairs.values()) {
        if (ids.length < 2) continue;
        ids.sort().forEach((id, i) => lanes.set(id, i - (ids.length - 1) / 2));
    }
    return lanes;
}