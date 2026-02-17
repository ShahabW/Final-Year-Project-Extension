// Get URL parameters
const urlParams = new URLSearchParams(window.location.search);
const hostname = urlParams.get('url') || 'Unknown website';
const tabId = parseInt(urlParams.get('tabId'));
const malicious = urlParams.get('malicious') || '0';
const suspicious = urlParams.get('suspicious') || '0';
const total = urlParams.get('total') || '0';
const level = urlParams.get('level') || 'Unknown';

// Update UI
document.getElementById('url').textContent = hostname;

// Handle close tab button
document.getElementById('closeTabBtn').addEventListener('click', async () => {
    if (tabId) {
        try {
            await chrome.tabs.remove(tabId);
        } catch {
            window.close();
        }
    } else {
        window.close();
    }
});

// Handle continue button - navigate to original URL
document.getElementById('continueBtn').addEventListener('click', async () => {
    if (tabId) {
        try {
            // Get the stored original URL
            const data = await chrome.storage.local.get([`blocked_${tabId}`]);
            const blocked = data[`blocked_${tabId}`];
            
            if (blocked?.originalUrl) {
                // Navigate to original URL
                await chrome.tabs.update(tabId, { url: blocked.originalUrl });
                // Clean up storage
                await chrome.storage.local.remove([`blocked_${tabId}`]);
            }
        } catch {
            window.close();
        }
    }
});
