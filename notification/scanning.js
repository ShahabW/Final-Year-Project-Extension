// Create floating particles
const particlesContainer = document.getElementById('particles');
for (let i = 0; i < 30; i++) {
    const particle = document.createElement('div');
    particle.className = 'particle';
    particle.style.left = Math.random() * 100 + '%';
    particle.style.top = Math.random() * 100 + '%';
    particle.style.animationDelay = Math.random() * 3 + 's';
    particle.style.animationDuration = (2 + Math.random() * 2) + 's';
    particlesContainer.appendChild(particle);
}

// Get filename from URL parameter
const params = new URLSearchParams(window.location.search);
const filename = params.get('file');
if (filename) {
    document.getElementById('filename').textContent = filename;
}
