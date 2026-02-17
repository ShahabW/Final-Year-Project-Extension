export class NeuroShieldApiClient {
    constructor(baseUrl = 'https://neuroshield-backend.onrender.com') {
        this.baseUrl = baseUrl;
    }

    async checkHealth() {
        try {
            const response = await fetch(`${this.baseUrl}/health`);
            return await response.json();
        } catch (error) {
            return { status: 'offline', error: error.message };
        }
    }

    async scanFile(fileBlob, fileName) {
        const formData = new FormData();
        formData.append('file', fileBlob, fileName);

        const response = await fetch(`${this.baseUrl}/scan`, {
            method: 'POST',
            body: formData
        });

        if (!response.ok) {
            const errText = await response.text();
            throw new Error(`API error: ${response.status} - ${errText}`);
        }

        return await response.json();
    }

    async getInfo() {
        const response = await fetch(`${this.baseUrl}/info`);
        return await response.json();
    }
}
