import { NeuroShieldApiClient } from '../lib/api-client.js';

// Default config structure matching background.js
const DEFAULT_CONFIG = {
    autoScan: true,
    threatThreshold: 0.07,
    maxFileSizeMB: 100,
    apiEndpoint: 'https://neuroshield-backend.onrender.com',
    whitelist: [],
    supportedExtensions: ['exe', 'dll', 'sys', 'scr', 'com', 'msi']
};

document.addEventListener('DOMContentLoaded', restoreOptions);

document.getElementById('saveSettings').addEventListener('click', saveOptions);
document.getElementById('testConnection').addEventListener('click', testConnection);
document.getElementById('clearHistory').addEventListener('click', clearHistory);
document.getElementById('exportHistory').addEventListener('click', exportHistory);

async function saveOptions() {
    const autoScan = document.getElementById('autoScan').checked;
    const threatThreshold = parseFloat(document.getElementById('threatThreshold').value);
    const maxFileSize = parseInt(document.getElementById('maxFileSize').value);
    const apiEndpoint = document.getElementById('apiEndpoint').value;

    const status = document.getElementById('saveStatus');

    try {
        // Validate
        if (isNaN(maxFileSize) || maxFileSize < 1) throw new Error("Invalid max file size");
        if (!apiEndpoint) throw new Error("API endpoint required");

        const settings = {
            autoScan,
            threatThreshold,
            maxFileSizeMB: maxFileSize,
            apiEndpoint: apiEndpoint.replace(/\/$/, '') // Remove trailing slash
        };

        await chrome.storage.local.set({ settings });

        status.textContent = 'Options saved.';
        status.className = 'status-msg success';
        setTimeout(() => {
            status.textContent = '';
        }, 2000);
    } catch (e) {
        status.textContent = 'Error: ' + e.message;
        status.className = 'status-msg error';
    }
}

async function restoreOptions() {
    const data = await chrome.storage.local.get(['settings']);
    const settings = { ...DEFAULT_CONFIG, ...(data.settings || {}) };

    document.getElementById('autoScan').checked = settings.autoScan;
    document.getElementById('threatThreshold').value = settings.threatThreshold;
    document.getElementById('maxFileSize').value = settings.maxFileSizeMB;
    document.getElementById('apiEndpoint').value = settings.apiEndpoint;
}

async function testConnection() {
    const endpoint = document.getElementById('apiEndpoint').value;
    const status = document.getElementById('connectionStatus');

    status.textContent = "Connecting...";
    status.className = "status-msg";

    const client = new NeuroShieldApiClient(endpoint);
    const result = await client.checkHealth();

    if (result.status === 'healthy' || result.status === 'online' || result.name) {
        status.textContent = "✅ Connected successfully!";
        status.className = "status-msg success";
    } else {
        status.textContent = "❌ Connection failed: " + (result.error || "Unknown error");
        status.className = "status-msg error";
    }
}

async function clearHistory() {
    if (confirm("Are you sure you want to clear scan history?")) {
        await chrome.storage.local.set({ scanHistory: [], stats: { totalScans: 0, threatsBlocked: 0 } });
        alert("History cleared.");
    }
}

async function exportHistory() {
    const data = await chrome.storage.local.get(['scanHistory']);
    const blob = new Blob([JSON.stringify(data.scanHistory || [], null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);

    chrome.downloads.download({
        url: url,
        filename: 'neuroshield_scan_history.json',
        saveAs: true
    });
}
