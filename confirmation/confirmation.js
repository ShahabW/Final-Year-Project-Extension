// Get URL parameters
const urlParams = new URLSearchParams(window.location.search);
const filename = urlParams.get('file') || 'Unknown file';
const downloadId = parseInt(urlParams.get('id'));
const severity = urlParams.get('severity') || 'High';
const probability = urlParams.get('probability') || '0';

// Update UI
document.getElementById('filename').textContent = filename;

// Handle discard button
document.getElementById('discardBtn').addEventListener('click', async () => {
    chrome.runtime.sendMessage({
        action: 'discardFile',
        downloadId: downloadId
    });
    window.close();
});

// Handle keep button
document.getElementById('keepBtn').addEventListener('click', async () => {
    chrome.runtime.sendMessage({
        action: 'keepFile',
        downloadId: downloadId
    });
    window.close();
});
