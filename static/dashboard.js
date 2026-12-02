"use strict";

(function () {
    const tbody = document.getElementById("event-log");
    const errorBox = document.getElementById("stream-error");

    if (!tbody) {
        return;
    }

    function makeCell(className, text) {
        const cell = document.createElement("td");
        cell.className = className;
        cell.textContent = text;
        return cell;
    }

    function makeBadge(className, text) {
        const badge = document.createElement("span");
        badge.className = "badge " + className;
        badge.textContent = text;
        return badge;
    }

    function riskClass(risk) {
        switch (risk) {
        case "CRITICAL": return "badge-critical";
        case "HIGH": return "badge-high";
        case "MEDIUM": return "badge-medium";
        case "LOW": return "badge-low";
        case "PQC_OBSERVED": return "badge-pqc";
        case "INFO": return "badge-info";
        default: return "badge-neutral";
        }
    }

    function actionClass(eventType) {
        switch (eventType) {
        case 1: return "badge-started";
        case 2: return "badge-success";
        case 3: return "badge-error";
        default: return "badge-neutral";
        }
    }

    function addRow(data) {
        const row = document.createElement("tr");

        const timeStr = data.observed_at
            ? new Date(data.observed_at).toLocaleTimeString()
            : new Date().toLocaleTimeString();
        const timeCell = makeCell("muted", timeStr);
        if (data.timestamp_monotonic_ns !== null &&
                data.timestamp_monotonic_ns !== undefined) {
            timeCell.title = "kernel_monotonic_ns=" + data.timestamp_monotonic_ns +
                " clock_domain=" + (data.clock_domain || "unknown");
        }

        const actionCell = document.createElement("td");
        actionCell.appendChild(makeBadge(
            actionClass(data.event_type), data.action || "Unknown"));

        const algorithm = data.algorithm || data.algo || "Unknown";
        const processName = data.process_name || data.proc || "Unknown";
        const pid = (data.pid === null || data.pid === undefined)
            ? "?" : String(data.pid);
        const containerId = data.container_id || data.container || "UNRESOLVED";
        const sourceName = data.source || "unknown";
        const eventId = data.event_id || "missing";
        const risk = data.risk || "UNKNOWN";

        const processCell = document.createElement("td");
        processCell.appendChild(document.createTextNode(processName + " "));
        const pidSpan = document.createElement("span");
        pidSpan.className = "pid";
        pidSpan.textContent = "(" + pid + ")";
        processCell.appendChild(pidSpan);

        const eventIdCell = makeCell(
            "muted",
            eventId.length > 24 ? eventId.slice(0, 24) + "\u2026" : eventId
        );
        eventIdCell.title = eventId;

        const riskCell = document.createElement("td");
        riskCell.appendChild(makeBadge(riskClass(risk), risk));
        if (data.assessment && data.assessment.explanation) {
            riskCell.title = data.assessment.explanation;
        }

        row.appendChild(timeCell);
        row.appendChild(actionCell);
        row.appendChild(makeCell("alg", algorithm));
        row.appendChild(processCell);
        row.appendChild(makeCell("muted", containerId));
        row.appendChild(makeCell("muted", sourceName));
        row.appendChild(eventIdCell);
        row.appendChild(riskCell);

        tbody.insertBefore(row, tbody.firstChild);
        while (tbody.children.length > 50) {
            tbody.removeChild(tbody.lastChild);
        }
    }

    function showStreamError() {
        if (errorBox) {
            errorBox.hidden = false;
        }
    }

    fetch("/api/v1/events?limit=50", { credentials: "same-origin" })
        .then(function (response) {
            if (!response.ok) {
                throw new Error("HTTP " + response.status);
            }
            return response.json();
        })
        .then(function (events) {
            events.reverse().forEach(addRow);
        })
        .catch(showStreamError);

    try {
        const source = new EventSource("/stream");
        source.onmessage = function (event) {
            try {
                addRow(JSON.parse(event.data));
            } catch (err) {
                // Ignore a malformed stream frame rather than executing it.
            }
        };
        source.onerror = showStreamError;
    } catch (err) {
        showStreamError();
    }
}());
