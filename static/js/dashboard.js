
// ==========================================
// SENTINELAI DASHBOARD
// ==========================================


// DOM elements
const totalAlerts = document.getElementById("total-alerts");
const highAlerts = document.getElementById("high-alerts");
const mediumAlerts = document.getElementById("medium-alerts");

const mlAttacks = document.getElementById("ml-attacks");
const alertsTable = document.getElementById("alerts-table");

const refreshButton = document.getElementById("refresh-alerts");


// Chart reference
let alertChart = null;
let allAlerts = [];

// ML pagination and filtering state
let allMLResults = [];
let currentPage = 1;
const recordsPerPage = 25;
let currentFilter = "ALL";


// ==========================================
// LOAD LOGIN SECURITY ALERTS
// ==========================================


async function loadAlerts() {

    try {

        alertsTable.innerHTML = `
            <tr>
                <td colspan="7" class="empty-state">
                    Loading security alerts...
                </td>
            </tr>
        `;

        const response = await fetch("/api/alert-history");
        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.error || "Unable to load alerts.");
        }

        const alerts = data.alerts;
        allAlerts = alerts;

        // Count alerts by severity
        const high = alerts.filter(
            alert => alert.severity === "HIGH"
        ).length;

        const medium = alerts.filter(
            alert => alert.severity === "MEDIUM"
        ).length;

        // Count alerts by status
        const newCount = alerts.filter(
            alert => (alert.status || "New").toLowerCase() === "new"
        ).length;

        const acknowledgedCount = alerts.filter(
            alert => (alert.status || "New").toLowerCase() === "acknowledged"
        ).length;

        const resolvedCount = alerts.filter(
            alert => (alert.status || "New").toLowerCase() === "resolved"
        ).length;

        // Update existing statistics
        totalAlerts.textContent = alerts.length;
        highAlerts.textContent = high;
        mediumAlerts.textContent = medium;

        // Update new status statistics
        document.getElementById("new-alerts").textContent = newCount;

        document.getElementById("acknowledged-alerts").textContent =
            acknowledgedCount;

        document.getElementById("resolved-alerts").textContent =
            resolvedCount;

        // Refresh alert table and chart
        displayAlerts(allAlerts);

        updateChart(high, medium, alerts.length - high - medium);

    } catch (error) {

        console.error("Alert loading error:", error);

        alertsTable.innerHTML = `
            <tr>
                <td colspan="7" class="empty-state">
                    Failed to load security alerts.
                </td>
            </tr>
        `;
    }
}

// ==========================================
// DISPLAY ALERTS IN TABLE
// ==========================================


function displayAlerts(alerts) {

    const severityFilter = document.getElementById("severity-filter").value;

    let filteredAlerts = alerts;

    if (severityFilter !== "ALL") {
        filteredAlerts = alerts.filter(
            alert => String(alert.severity).trim().toUpperCase() === severityFilter
        );
    }

    alertsTable.innerHTML = "";

    if (filteredAlerts.length === 0) {
        alertsTable.innerHTML = `
            <tr>
                <td colspan="8" class="empty-state">
                    No alerts found for this severity.
                </td>
            </tr>
        `;
        return;
    }

    filteredAlerts.forEach(alert => {

        const row = document.createElement("tr");

        const values = [
            alert.alert_id,
            alert.threat_type,
            alert.source_ip,
            alert.severity,
            alert.detected_at
        ];

        values.forEach(value => {
            const cell = document.createElement("td");
            cell.textContent = value ?? "N/A";
            row.appendChild(cell);
        });

        // Status cell
        const statusCell = document.createElement("td");
        const statusBadge = document.createElement("span");

        const currentStatus = alert.status || "New";

        statusBadge.textContent = currentStatus;
        statusBadge.className =
            `alert-status status-${currentStatus.toLowerCase()}`;

        statusCell.appendChild(statusBadge);
        row.appendChild(statusCell);

        // Action cell
        const actionCell = document.createElement("td");
        const statusSelect = document.createElement("select");

        const statuses = ["New", "Acknowledged", "Resolved"];

        statuses.forEach(status => {
            const option = document.createElement("option");
            option.value = status;
            option.textContent = status;

            if (status === currentStatus) {
                option.selected = true;
            }

            statusSelect.appendChild(option);
        });

        statusSelect.addEventListener("change", async () => {

            const newStatus = statusSelect.value;

            try {
                const response = await fetch(
                    `/api/alerts/${encodeURIComponent(alert.alert_id)}/status`,
                    {
                        method: "PUT",
                        headers: {
                            "Content-Type": "application/json"
                        },
                        body: JSON.stringify({ status: newStatus })
                    }
                );

                if (!response.ok) {
                    throw new Error("Failed to update alert status");
                }

                alert.status = newStatus;

                statusBadge.textContent = newStatus;
                statusBadge.className =
                    `alert-status status-${newStatus.toLowerCase()}`;

                console.log("Alert status updated:", alert.alert_id);

            } catch (error) {
                console.error(error);
                window.alert("Could not update alert status. Please try again.");
                statusSelect.value = alert.status || "New";
            }
        });

        actionCell.appendChild(statusSelect);
        row.appendChild(actionCell);

        // Investigation cell
        const investigateCell = document.createElement("td");
        const investigateButton = document.createElement("button");

        investigateButton.textContent = "View Details";
        investigateButton.className = "investigate-btn";

        investigateButton.addEventListener("click", () => {

            const modal = document.getElementById("alert-modal");
            const detailsContainer = document.getElementById("alert-details");

            detailsContainer.innerHTML = "";

            const details = {
                "Alert ID": alert.alert_id,
                "Threat Type": alert.threat_type,
                "Source IP": alert.source_ip,
                "Username": alert.username || "N/A",
                "Severity": alert.severity,
                "Detected At": alert.detected_at,
                "Status": alert.status || "New",
                "Additional Details": JSON.stringify(
                    alert.details || {},
                    null,
                    2
                )
            };

            Object.entries(details).forEach(([key, value]) => {

                const paragraph = document.createElement("p");
                const strong = document.createElement("strong");

                strong.textContent = key + ": ";

                paragraph.appendChild(strong);
                paragraph.appendChild(
                    document.createTextNode(String(value))
                );

                detailsContainer.appendChild(paragraph);
            });

            modal.style.display = "flex";
        });

        investigateCell.appendChild(investigateButton);
        row.appendChild(investigateCell);

        alertsTable.appendChild(row);
    });
}

// Close investigation modal
document.getElementById("close-alert-modal").addEventListener("click", () => {
    document.getElementById("alert-modal").style.display = "none";
});

// Close modal when clicking outside
document.getElementById("alert-modal").addEventListener("click", (event) => {
    if (event.target.id === "alert-modal") {
        event.target.style.display = "none";
    }
});

// ==========================================
// ALERT DISTRIBUTION CHART
// ==========================================

function updateChart(high, medium, low) {

    const canvas = document.getElementById("alertChart");

    if (alertChart) {
        alertChart.destroy();
    }

    alertChart = new Chart(canvas, {

        type: "doughnut",

        data: {

            labels: ["High", "Medium", "Low"],

            datasets: [{

                data: [high, medium, low],

                backgroundColor: [
                    "#ef4444",
                    "#f59e0b",
                    "#22c55e"
                ],

                borderWidth: 0,

                hoverOffset: 8

            }]

        },

        options: {

            responsive: true,

            maintainAspectRatio: false,

            plugins: {

                legend: {

                    position: "bottom",

                    labels: {

                        color: "#8491a5",

                        padding: 20,

                        usePointStyle: true

                    }

                }

            }

        }

    });

}


// ==========================================
// ANALYZE NETWORK TRAFFIC
// ==========================================
// Display ML results with filtering and pagination
function displayMLResults() {

    const resultsTable = document.getElementById("ml-results-table");
    const resultsCount = document.getElementById("ml-results-count");
    const pageNumber = document.getElementById("page-number");
    const previousButton = document.getElementById("previous-page");
    const nextButton = document.getElementById("next-page");

    // Apply the selected filter
    let filteredResults = allMLResults;

    if (currentFilter !== "ALL") {
        filteredResults = allMLResults.filter(
            result => result.prediction === currentFilter
        );
    }

    // Calculate pagination
    const totalPages = Math.ceil(
        filteredResults.length / recordsPerPage
    );

    // Keep the current page within valid limits
    if (totalPages === 0) {
        currentPage = 1;
    } else if (currentPage > totalPages) {
        currentPage = totalPages;
    }

    const startIndex = (currentPage - 1) * recordsPerPage;
    const endIndex = startIndex + recordsPerPage;

    const pageResults = filteredResults.slice(
        startIndex,
        endIndex
    );

    // Clear the existing table
    resultsTable.innerHTML = "";

    // Display the records for this page
    pageResults.forEach(result => {

        const row = document.createElement("tr");

        const values = [
            result.record_index,
            result.prediction,
            (result.attack_probability * 100).toFixed(2) + "%",
            result.threshold,
            result.severity
        ];

        values.forEach((value, index) => {

            const cell = document.createElement("td");
            cell.textContent = value;

            if (index === 1) {
                cell.className = result.prediction === "ATTACK"
                    ? "prediction-attack"
                    : "prediction-benign";
            }

            if (index === 4) {
                cell.className = result.severity === "HIGH"
                    ? "severity-high"
                    : "severity-low";
            }

            row.appendChild(cell);
        });

        resultsTable.appendChild(row);
    });

    // Handle empty results
    if (pageResults.length === 0) {
        resultsTable.innerHTML = `
            <tr>
                <td colspan="5" class="empty-state">
                    No records found.
                </td>
            </tr>
        `;
    }

    // Update information
    resultsCount.textContent =
        `Showing ${pageResults.length} of ${filteredResults.length} filtered records (${allMLResults.length} total).`;

    pageNumber.textContent =
        `Page ${currentPage} of ${Math.max(totalPages, 1)}`;

    // Enable or disable pagination buttons
    previousButton.disabled = currentPage === 1;
    nextButton.disabled =
        currentPage >= totalPages || totalPages === 0;
}


function exportMLResults() {

    // Apply the currently selected filter
    let filteredResults = allMLResults;

    if (currentFilter !== "ALL") {
        filteredResults = allMLResults.filter(
            result => result.prediction === currentFilter
        );
    }

    // Check whether results are available
    if (filteredResults.length === 0) {
        alert("No results available to export.");
        return;
    }

    // Define CSV column headings
    const headers = [
        "Record Index",
        "Prediction",
        "Attack Probability",
        "Threshold",
        "Severity"
    ];

    // Convert predictions into CSV rows
    const rows = filteredResults.map(result => [
        result.record_index,
        result.prediction,
        result.attack_probability,
        result.threshold,
        result.severity
    ]);

    // Combine headings and data
    const csvContent = [
        headers.join(","),
        ...rows.map(row => row.join(","))
    ].join("\n");

    // Create a downloadable CSV file
    const blob = new Blob(
        [csvContent],
        { type: "text/csv;charset=utf-8;" }
    );

    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");
    link.href = url;
    link.download = "SentinelAI_ML_Report.csv";

    document.body.appendChild(link);
    link.click();

    document.body.removeChild(link);
    URL.revokeObjectURL(url);

}


async function analyzeNetworkTraffic() {

    const fileInput = document.getElementById("network-file");
    const status = document.getElementById("ml-status");
    const analyzeButton = document.getElementById("analyze-btn");

    const file = fileInput.files[0];

    if (!file) {
        status.textContent = "Please select a CSV file first.";
        return;
    }

    const formData = new FormData();
    formData.append("file", file);

    status.textContent = "Analyzing network traffic...";
    analyzeButton.disabled = true;

    try {

        const response = await fetch("/api/ml/analyze", {
            method: "POST",
            body: formData
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.error || "Analysis failed.");
        }

        // Update ML statistics
        document.getElementById("ml-total").textContent =
            data.total_records;

        document.getElementById("ml-detected").textContent =
            data.attacks_detected;

        document.getElementById("ml-benign").textContent =
            data.benign_records;

        mlAttacks.textContent = data.attacks_detected;

        // Store all ML predictions
        allMLResults = data.results;

        // Reset pagination and filtering
        currentPage = 1;
        currentFilter = "ALL";
        mlFilter.value = "ALL";

        // Display the first page
        displayMLResults();

        status.textContent = "Network analysis completed successfully!";

    } catch (error) {

        console.error("ML Analysis Error:", error);
        status.textContent = error.message;

    } finally {

        analyzeButton.disabled = false;

    }
}

// ==========================================
// EVENT LISTENERS
// ==========================================

refreshButton.addEventListener("click", loadAlerts);

document.getElementById("analyze-btn").addEventListener(
    "click",
    analyzeNetworkTraffic
);


// ==========================================
// INITIALIZE DASHBOARD
// ==========================================

loadAlerts();

// ML filter event listener
const mlFilter = document.getElementById("ml-filter");

mlFilter.addEventListener("change", () => {
    currentFilter = mlFilter.value;
    currentPage = 1;
    displayMLResults();
});


// Previous page button
document.getElementById("previous-page")
    .addEventListener("click", () => {

        if (currentPage > 1) {
            currentPage--;
            displayMLResults();
        }
    });


// Next page button
document.getElementById("next-page")
    .addEventListener("click", () => {

        currentPage++;
        displayMLResults();
    });

    // CSV export event listener
document.getElementById("export-ml-csv")
    .addEventListener("click", exportMLResults);
const severityFilter = document.getElementById("severity-filter");

severityFilter.addEventListener("change", () => {
    displayAlerts(allAlerts);
});