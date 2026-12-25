
const express = require("express");
const cors = require("cors");
const dotenv = require("dotenv");
const axios = require("axios");
const fs = require("fs");
const path = require("path");
const { randomUUID } = require("crypto");

dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;
const PYTHON_ENGINE_URL =
  process.env.PYTHON_ENGINE_URL || "http://127.0.0.1:8000";

const DATA_DIR = path.join(__dirname, "../data");
const INCIDENTS_FILE = path.join(DATA_DIR, "incidents.json");

const VALID_STATUSES = ["Open", "Investigating", "Resolved"];

app.use(cors({
  origin: process.env.FRONTEND_URL || "http://localhost:5173",
}));

app.use(express.json({ limit: "1mb" }));

// Local incident storage
function ensureStorage() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }

  if (!fs.existsSync(INCIDENTS_FILE)) {
    fs.writeFileSync(INCIDENTS_FILE, "[]", "utf8");
  }
}

function readIncidents() {
  ensureStorage();

  try {
    const data = fs.readFileSync(INCIDENTS_FILE, "utf8");
    const incidents = JSON.parse(data);

    return Array.isArray(incidents) ? incidents : [];
  } catch (error) {
    throw new Error("Incident storage could not be read.");
  }
}

function writeIncidents(incidents) {
  ensureStorage();

  const temporaryFile = `${INCIDENTS_FILE}.tmp`;

  fs.writeFileSync(
    temporaryFile,
    JSON.stringify(incidents, null, 2),
    "utf8"
  );

  fs.renameSync(temporaryFile, INCIDENTS_FILE);
}

// Create incident from analysis result
function createIncident(type, input, analysis) {
  if (!analysis || !Array.isArray(analysis.indicators)) {
    return null;
  }

  if (analysis.indicators.length === 0) {
    return null;
  }

  const incidents = readIncidents();

  const incident = {
    id: randomUUID(),
    title: `${type.toUpperCase()} Threat Detected`,
    type,
    input: input.slice(0, 500),
    hostname: analysis.hostname || null,
    risk_score: analysis.risk_score ?? 0,
    risk_level: analysis.risk_level || "Unknown",
    indicator_count: analysis.indicator_count ?? analysis.indicators.length,
    indicators: analysis.indicators,
    status: "Open",
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    resolution_note: null,
  };

  incidents.unshift(incident);
  writeIncidents(incidents);

  return incident;
}

// Health Check
app.get("/api/health", (req, res) => {
  res.status(200).json({
    success: true,
    message: "SentryFlow AI Backend is running",
    status: "healthy",
    timestamp: new Date().toISOString(),
  });
});

// Python Engine Health Check
app.get("/api/engine/health", async (req, res) => {
  try {
    const response = await axios.get(
      `${PYTHON_ENGINE_URL}/health`,
      { timeout: 5000 }
    );

    res.status(200).json({
      success: true,
      node_backend: "connected",
      python_engine: response.data,
    });
  } catch (error) {
    res.status(503).json({
      success: false,
      message: "Python Security Engine is unavailable.",
    });
  }
});

// Email Analysis
app.post("/api/analyze/email", async (req, res) => {
  const { email } = req.body || {};

  if (typeof email !== "string" || !email.trim()) {
    return res.status(400).json({
      success: false,
      message: "Valid email content is required.",
    });
  }

  try {
    const response = await axios.post(
      `${PYTHON_ENGINE_URL}/analyze/email`,
      { email },
      { timeout: 15000 }
    );

    const analysis = response.data;
    const incident = createIncident("email", email, analysis);

    return res.status(200).json({
      ...analysis,
      incident_created: Boolean(incident),
      incident,
    });
  } catch (error) {
    console.error("Email analysis error:", error.message);

    return res.status(error.response?.status || 503).json({
      success: false,
      message: error.response?.data?.detail ||
        "Email analysis service is unavailable.",
    });
  }
});

// URL Analysis
app.post("/api/analyze/url", async (req, res) => {
  const { url } = req.body || {};

  if (typeof url !== "string" || !url.trim()) {
    return res.status(400).json({
      success: false,
      message: "Valid URL is required.",
    });
  }

  try {
    const response = await axios.post(
      `${PYTHON_ENGINE_URL}/analyze/url`,
      { url },
      { timeout: 15000 }
    );

    const analysis = response.data;
    const incident = createIncident("url", url, analysis);

    return res.status(200).json({
      ...analysis,
      incident_created: Boolean(incident),
      incident,
    });
  } catch (error) {
    console.error("URL analysis error:", error.message);

    return res.status(error.response?.status || 503).json({
      success: false,
      message: error.response?.data?.detail ||
        "URL analysis service is unavailable.",
    });
  }
});

// Get all incidents
app.get("/api/incidents", (req, res) => {
  try {
    const incidents = readIncidents();

    return res.status(200).json({
      success: true,
      total: incidents.length,
      incidents,
    });
  } catch (error) {
    console.error("Incident listing error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to retrieve incidents.",
    });
  }
});

// Get incident details
app.get("/api/incidents/:id", (req, res) => {
  try {
    const incidents = readIncidents();

    const incident = incidents.find(
      (item) => item.id === req.params.id
    );

    if (!incident) {
      return res.status(404).json({
        success: false,
        message: "Incident not found.",
      });
    }

    return res.status(200).json({
      success: true,
      incident,
    });
  } catch (error) {
    return res.status(500).json({
      success: false,
      message: "Unable to retrieve incident details.",
    });
  }
});

// Update incident status
app.patch("/api/incidents/:id/status", (req, res) => {
  const { status, resolution_note } = req.body || {};

  if (!VALID_STATUSES.includes(status)) {
    return res.status(400).json({
      success: false,
      message: "Status must be Open, Investigating, or Resolved.",
    });
  }

  if (
    resolution_note !== undefined &&
    (typeof resolution_note !== "string" ||
      resolution_note.length > 1000)
  ) {
    return res.status(400).json({
      success: false,
      message: "Resolution note must be a string under 1000 characters.",
    });
  }

  try {
    const incidents = readIncidents();

    const index = incidents.findIndex(
      (item) => item.id === req.params.id
    );

    if (index === -1) {
      return res.status(404).json({
        success: false,
        message: "Incident not found.",
      });
    }

    incidents[index].status = status;
    incidents[index].updated_at = new Date().toISOString();

    if (status === "Resolved") {
      incidents[index].resolution_note =
        resolution_note?.trim() || "Marked as resolved.";
    } else {
      incidents[index].resolution_note = null;
    }

    writeIncidents(incidents);

    return res.status(200).json({
      success: true,
      message: "Incident status updated successfully.",
      incident: incidents[index],
    });
  } catch (error) {
    console.error("Incident update error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to update incident.",
    });
  }
});

// Unknown Routes
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: "API route not found.",
  });
});

// Error Handler
app.use((err, req, res, next) => {
  console.error("Server error:", err.message);

  res.status(500).json({
    success: false,
    message: "Internal server error.",
  });
});

// Start Server
ensureStorage();

app.listen(PORT, () => {
  console.log(`SentryFlow AI backend running on port ${PORT}`);
  console.log(`Python Engine URL: ${PYTHON_ENGINE_URL}`);
  console.log("Security Incident Management enabled.");
});
