(() => {
    'use strict';

    const card = document.querySelector('[data-path-controller]');
    const nodeId = card?.dataset.nodeId;
    if (!nodeId || !/^[a-f0-9]{24}(?![\s\S])/.test(nodeId)) return;
    const status = card.querySelector('[data-controller-status]');
    const release = card.querySelector('[data-controller-release]');
    const version = release.querySelector('bdi');
    const refresh = card.querySelector('[data-controller-refresh]');
    const copy = status.dataset;
    const validVersion = value => typeof value === 'string' && value.length <= 128 &&
        /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?(?![\s\S])/.test(value);

    async function read() {
        if (refresh.disabled) return;
        refresh.disabled = true;
        status.textContent = copy.loading;
        release.hidden = true;
        version.textContent = '';
        try {
            const response = await fetch(`/api/nodes/${nodeId}/path-controller`, {
                method: 'GET', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
            });
            if (!response.ok) throw new Error();
            const data = await response.json();
            if (data?.applicable === false && data.status === 'not-applicable') {
                card.hidden = true;
            } else if (data?.applicable !== true || typeof data.expected !== 'boolean') {
                status.textContent = copy.unavailable;
            } else if (data.status === 'missing') {
                status.textContent = data.expected ? copy.missingExpected : copy.missing;
            } else if (data.status === 'unverified') {
                status.textContent = copy.unverified;
            } else if (['running', 'stopped'].includes(data.status) && (data.release === 'legacy' || validVersion(data.release))) {
                status.textContent = copy[data.status];
                version.textContent = data.release === 'legacy' ? copy.legacy : data.release;
                release.hidden = false;
            } else {
                status.textContent = copy.unavailable;
            }
        } catch {
            status.textContent = copy.unavailable;
        } finally {
            refresh.disabled = false;
        }
    }

    refresh.addEventListener('click', read);
    void read();
})();
