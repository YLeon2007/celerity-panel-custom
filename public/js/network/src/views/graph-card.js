import { t } from '../core/i18n.js';
import { h, clear } from '../ui/dom.js';
import { roleTag, dot } from '../ui/format.js';

export const CARD_W = 200;
export const CARD_H = 60;

// The map supplies its interactive extras. Preview supplies only display data.
export function renderGraphCard(el, { role, status, flag, label, roleLabel, extras }) {
    el.className = `nmg-card r-${role} s-${status}${role === 'internet' ? ' internet' : ''}`;
    clear(el);
    if (role === 'internet') {
        el.append(h('div.flag', null, '🌐'), h('div.nm', null, t('map.internet')));
        return;
    }
    el.append(
        h('div.flag', null, flag || '🖥️'),
        h('div.body', null,
            h('div.nm', null, label),
            h('div.meta', null, roleTag(role, roleLabel), extras)),
        h('span.st', null, dot(status)));
}

// The same cubic as the map, with the axes swapped for narrow Preview layouts.
export function graphCurve(sp, tp, sourceHalf, targetHalf, z, bend = 0, vertical = false) {
    if (vertical) {
        sp = { x: sp.y, y: sp.x };
        tp = { x: tp.y, y: tp.x };
    }
    const direction = sp.x <= tp.x ? 1 : -1;
    const x1 = sp.x + direction * sourceHalf;
    const y1 = sp.y;
    const x2 = tp.x - direction * targetHalf;
    const y2 = tp.y;
    const dx = direction * Math.max(40 * z, Math.abs(x2 - x1) * 0.5);
    const c1 = x1 + dx;
    const c2 = x2 - dx;
    const pair = (x, y) => vertical ? `${y},${x}` : `${x},${y}`;
    const px = (x1 + 3 * c1 + 3 * c2 + x2) / 8;
    const py = (y1 + y2) / 2 + 0.75 * bend;
    return {
        d: `M${pair(x1, y1)} C${pair(c1, y1 + bend)} ${pair(c2, y2 + bend)} ${pair(x2, y2)}`,
        px: vertical ? py : px,
        py: vertical ? px : py,
    };
}
