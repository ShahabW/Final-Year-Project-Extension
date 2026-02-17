document.addEventListener('DOMContentLoaded', updateUI);

document.getElementById('openSettings').addEventListener('click', () => {
    if (chrome.runtime.openOptionsPage) {
        chrome.runtime.openOptionsPage();
    } else {
        window.open(chrome.runtime.getURL('options/options.html'));
    }
});

document.getElementById('clearHistory').addEventListener('click', async () => {
    if (confirm('Clear scan history and reset stats?')) {
        await chrome.storage.local.set({ 
            scanHistory: [],
            scanStats: { totalScans: 0, threatsBlocked: 0 }
        });
        updateUI();
    }
});

async function updateUI() {
    const data = await chrome.storage.local.get(['scanStats', 'scanHistory']);
    const stats = data.scanStats || { totalScans: 0, threatsBlocked: 0 };
    const history = data.scanHistory || [];

    // Update Stats
    document.getElementById('totalScans').textContent = stats.totalScans;
    document.getElementById('threatsBlocked').textContent = stats.threatsBlocked;

    // Update History List
    const scanList = document.getElementById('scanList');
    scanList.innerHTML = '';

    if (history.length === 0) {
        scanList.innerHTML = '<div class="empty-state">No scans yet. Download a file to see it here.</div>';
        return;
    }

    // Show last 20 scans (newest first)
    history.slice().reverse().slice(0, 20).forEach(scan => {
        const date = new Date(scan.timestamp);
        const timeStr = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

        // Clean filename: remove path, handle potential temp names
        let displayName = scan.filename;
        if (displayName) {
            displayName = displayName.split('\\').pop().split('/').pop();

            // Fix: If it looks like a temp file (scan_...), try to make it look nicer or check if we have original name
            // For now, we rely on background.js saving the correct name.
        } else {
            displayName = "Unknown File";
        }

        const item = document.createElement('div');
        item.className = 'scan-item';

        const statusClass = scan.status === 'blocked' ? 'blocked' : 'clean';
        const statusText = scan.status === 'blocked' ? 'BLOCKED' : 'CLEAN';

        item.innerHTML = `
            <div class="file-info">
                <div class="filename" title="${scan.filename}">${displayName}</div>
                <div class="timestamp">${timeStr}</div>
            </div>
            <div class="scan-status ${statusClass}">
                ${statusText}
            </div>
        `;

        scanList.appendChild(item);
    });
}

// Auto-refresh stats when popup is open
chrome.storage.onChanged.addListener((changes, namespace) => {
    if (namespace === 'local' && (changes.scanStats || changes.scanHistory)) {
        updateUI();
    }
});
