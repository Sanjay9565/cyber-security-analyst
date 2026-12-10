console.log("🚀 Dashboard Loaded");
let packetEl = document.getElementById("packetCount");
let threatEl = document.getElementById("threatCount");
let alertBox = document.getElementById("alertList");
let ipBox = document.getElementById("recentIps");

let pulseData = [];
let pulseChart;

function initChart() {
    const ctx = document.getElementById('liveChart').getContext('2d');

    pulseChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: [],
            datasets: [{
                label: 'Malicious Activity',
                data: [],
                borderColor: '#ff4d4d',
                backgroundColor: 'rgba(255,77,77,0.2)',
                tension: 0.4,
                fill: true
            }]
        },
        options: {
            animation: false,
            scales: {
                y: { beginAtZero: true }
            }
        }
    });
}

function updateDashboard(data) {

    packetEl.innerText = data.packets_processed;
    threatEl.innerText = data.blocked_ips;

    // Alerts
    alertBox.innerHTML = "";
    data.alerts.slice(-5).reverse().forEach(a => {
        alertBox.innerHTML += `
            <div class="alert-item">
                ${a.time} → ${a.ip} (${a.type})
            </div>
        `;
    });

    // Recent IPs
    ipBox.innerHTML = "";
    data.recent_ips.slice(-10).reverse().forEach(i => {
        ipBox.innerHTML += `
            <div class="ip-item">
                ${i.time} → ${i.ip}
            </div>
        `;
    });

    // Pulse graph
    pulseChart.data.labels.push(new Date().toLocaleTimeString());
    pulseChart.data.datasets[0].data.push(data.malicious_count);

    if (pulseChart.data.labels.length > 15) {
        pulseChart.data.labels.shift();
        pulseChart.data.datasets[0].data.shift();
    }

    pulseChart.update();
}

function fetchState() {
    fetch('/api/state')
        .then(res => res.json())
        .then(data => {
            updateDashboard(data);
        });
}

window.onload = function () {
    initChart();
    setInterval(fetchState, 1000);
};