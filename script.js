// Theme Toggle
const themeBtn = document.getElementById('themeBtn');
const htmlElement = document.documentElement;

// Check for saved theme preference or default to light
const currentTheme = localStorage.getItem('theme') || 'light';
if (currentTheme === 'dark') {
    document.body.classList.add('dark-mode');
    themeBtn.textContent = '☀️';
}

themeBtn.addEventListener('click', () => {
    document.body.classList.toggle('dark-mode');
    const isDark = document.body.classList.contains('dark-mode');
    localStorage.setItem('theme', isDark ? 'dark' : 'light');
    themeBtn.textContent = isDark ? '☀️' : '🌙';
});

// History Management
let searchHistory = [];
const historyList = document.getElementById('historyList');
const clearHistoryBtn = document.getElementById('clearHistoryBtn');
const API_BASE = 'http://localhost:3000/api';

// Load history from backend on page load
async function loadHistory() {
    try {
        const response = await fetch(`${API_BASE}/history`, {
            method: 'GET',
            headers: { 'Content-Type': 'application/json' }
        });
        
        if (response.ok) {
            const data = await response.json();
            searchHistory = data.history || [];
            displayHistory();
        } else {
            // Fallback to localStorage if backend unavailable
            searchHistory = JSON.parse(localStorage.getItem('searchHistory')) || [];
            displayHistory();
        }
    } catch (error) {
        console.log('Backend not available, using localStorage');
        searchHistory = JSON.parse(localStorage.getItem('searchHistory')) || [];
        displayHistory();
    }
}

// Save search to history
async function addToHistory(emailHeader, senderIP, threatAnalysis = null) {
    const timestamp = new Date().toLocaleString();
    const historyEntry = {
        id: Date.now(),
        emailPreview: emailHeader.substring(0, 50) + '...',
        senderIP: senderIP || 'Not found',
        timestamp: timestamp,
        fullHeader: emailHeader,
        threatScore: threatAnalysis?.threatScore || 0,
        threatLevel: threatAnalysis?.threatLevel || 'UNKNOWN',
        threatIndicators: threatAnalysis?.indicators || [],
        geolocation: threatAnalysis?.analysis?.ipGeolocation || {},
        reputation: threatAnalysis?.analysis?.ipReputation || {}
    };

    searchHistory.unshift(historyEntry); // Add to beginning
    if (searchHistory.length > 20) searchHistory.pop(); // Keep only last 20

    // Save to backend
    try {
        await fetch(`${API_BASE}/history`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(historyEntry)
        });
    } catch (error) {
        console.log('Backend unavailable, saving to localStorage');
    }

    // Also save to localStorage as backup
    localStorage.setItem('searchHistory', JSON.stringify(searchHistory));
    displayHistory();
}

// Display history items
function displayHistory() {
    if (searchHistory.length === 0) {
        historyList.innerHTML = '<p class="no-history">No searches yet</p>';
        return;
    }

    historyList.innerHTML = searchHistory.map(entry => {
        const threatLevelColor = {
            'SAFE': '#00ff00',
            'LOW': '#00d9ff',
            'MEDIUM': '#ffff00',
            'HIGH': '#ff8800',
            'CRITICAL': '#ff0000'
        };
        
        const threatEmoji = {
            'SAFE': '✓',
            'LOW': '⚠️',
            'MEDIUM': '⚠️',
            'HIGH': '🔴',
            'CRITICAL': '🚨'
        };
        
        const threatBgColor = {
            'SAFE': 'rgba(0, 255, 0, 0.1)',
            'LOW': 'rgba(0, 217, 255, 0.1)',
            'MEDIUM': 'rgba(255, 255, 0, 0.1)',
            'HIGH': 'rgba(255, 136, 0, 0.1)',
            'CRITICAL': 'rgba(255, 0, 0, 0.1)'
        };
        
        const threatLevel = entry.threatLevel || 'SAFE';
        const threatScore = entry.threatScore || 0;
        
        return `
        <div class="history-item" onclick="loadFromHistory(${entry.id})">
            <div class="history-item-text" title="${entry.emailPreview}">
                🔍 IP: ${entry.senderIP} <br>
                <span style="color: ${threatLevelColor[threatLevel]}; font-weight: bold;">
                    ${threatEmoji[threatLevel]} ${threatLevel} (${threatScore}/100)
                </span><br>
                <small>${entry.timestamp}</small>
            </div>
            <button class="history-item-delete" onclick="deleteHistoryItem(${entry.id}, event)">✕</button>
        </div>
        `;
    }).join('');
}

// Load from history
function loadFromHistory(id) {
    const entry = searchHistory.find(e => e.id === id);
    if (entry) {
        document.getElementById('emailHeader').value = entry.fullHeader;
        analyzeEmailHeader();
    }
}

// Delete single history item
async function deleteHistoryItem(id, event) {
    event.stopPropagation();
    
    searchHistory = searchHistory.filter(e => e.id !== id);
    localStorage.setItem('searchHistory', JSON.stringify(searchHistory));
    
    // Delete from backend
    try {
        await fetch(`${API_BASE}/history/${id}`, {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json' }
        });
    } catch (error) {
        console.log('Backend unavailable');
    }
    
    displayHistory();
}

// Clear all history
clearHistoryBtn.addEventListener('click', async () => {
    if (confirm('Are you sure you want to clear all search history?')) {
        searchHistory = [];
        localStorage.removeItem('searchHistory');
        
        // Clear from backend
        try {
            await fetch(`${API_BASE}/history`, {
                method: 'DELETE',
                headers: { 'Content-Type': 'application/json' }
            });
        } catch (error) {
            console.log('Backend unavailable');
        }
        
        displayHistory();
    }
});

// Email Header Analyzer
const analyzerForm = document.getElementById('analyzerForm');
const emailHeaderInput = document.getElementById('emailHeader');
const resultsSection = document.getElementById('resultsSection');
const resultsContent = document.getElementById('resultsContent');

analyzerForm.addEventListener('submit', (e) => {
    e.preventDefault();
    analyzeEmailHeader();
});

async function analyzeEmailHeader() {
    const headerText = emailHeaderInput.value.trim();
    
    if (!headerText) {
        alert('Please paste an email header to analyze');
        return;
    }

    // Show loading message
    resultsSection.style.display = 'block';
    resultsContent.innerHTML = '<div style="text-align: center; padding: 2rem;"><h3>🔍 Analyzing email header...</h3><p>Please wait while we fetch geolocation and threat data...</p></div>';

    // Parse email header
    const results = parseEmailHeader(headerText);
    
    // Perform threat analysis (ASYNC - wait for it to complete)
    await performThreatAnalysis(results, headerText);
    
    // Display results (after geolocation and threat data is loaded)
    displayResults(results);
}

// Perform comprehensive threat analysis
async function performThreatAnalysis(results, headerText) {
    if (!results.senderIP) return;

    try {
        // Fetch geolocation
        const geoResponse = await fetch(`${API_BASE}/geoip/${results.senderIP}`);
        const geoData = await geoResponse.json();
        results.geolocation = geoData.location;
        
        // Debug log
        console.log('Geolocation Data:', results.geolocation);

        // Fetch reputation
        const repResponse = await fetch(`${API_BASE}/reputation/${results.senderIP}`);
        const repData = await repResponse.json();
        results.reputation = repData.reputation;

        // Extract authentication status
        const spf = headerText.includes('spf=') ? 'Present' : null;
        const dkim = headerText.includes('dkim=') ? 'Present' : null;
        const dmarc = headerText.includes('dmarc=') ? 'Present' : null;

        // Analyze threat level
        const analysisRequest = {
            emailData: {
                senderEmail: results.senderEmail,
                receivedFrom: results.receivedFrom,
                spf: spf,
                dkim: dkim,
                dmarc: dmarc,
                date: results.date,
                subject: results.subject
            },
            geoData: results.geolocation,
            reputationData: results.reputation
        };

        const analysisResponse = await fetch(`${API_BASE}/analyze`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(analysisRequest)
        });

        const analysisData = await analysisResponse.json();
        results.threatAnalysis = analysisData.analysis;

        // Add to history with threat data
        addToHistory(headerText, results.senderIP, analysisData.analysis);

    } catch (error) {
        console.log('Threat analysis error:', error);
    }
}


function parseEmailHeader(headerText) {
    const results = {
        senderIP: null,
        senderEmail: null,
        receivedFrom: [],
        date: null,
        subject: null,
        replyTo: null,
        authentication: []
    };

    const lines = headerText.split('\n');
    
    lines.forEach(line => {
        const trimmedLine = line.trim();
        
        // Extract From
        if (trimmedLine.toLowerCase().startsWith('from:')) {
            results.senderEmail = trimmedLine.substring(5).trim();
        }
        
        // Extract Subject
        if (trimmedLine.toLowerCase().startsWith('subject:')) {
            results.subject = trimmedLine.substring(8).trim();
        }
        
        // Extract Date
        if (trimmedLine.toLowerCase().startsWith('date:')) {
            results.date = trimmedLine.substring(5).trim();
        }
        
        // Extract Reply-To
        if (trimmedLine.toLowerCase().startsWith('reply-to:')) {
            results.replyTo = trimmedLine.substring(9).trim();
        }
        
        // Extract IP from Received headers
        if (trimmedLine.toLowerCase().startsWith('received:')) {
            const receivedLine = trimmedLine.substring(9);
            results.receivedFrom.push(receivedLine);
            
            // Extract IP address (IPv4)
            const ipMatch = receivedLine.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
            if (ipMatch && !results.senderIP) {
                results.senderIP = ipMatch[0];
            }
        }
        
        // Extract authentication methods
        if (trimmedLine.toLowerCase().includes('spf=') || 
            trimmedLine.toLowerCase().includes('dkim=') || 
            trimmedLine.toLowerCase().includes('dmarc=')) {
            results.authentication.push(trimmedLine);
        }
    });
    
    return results;
}

function displayResults(results) {
    let html = '';
    
    // THREAT ANALYSIS SECTION (NEW!)
    if (results.threatAnalysis) {
        const threat = results.threatAnalysis;
        const threatLevelClass = threat.threatLevel.toLowerCase();
        
        html += `
            <div class="threat-analysis-card threat-${threatLevelClass}">
                <div class="threat-header">
                    <h4>🔒 Threat Analysis</h4>
                    <div class="threat-score threat-${threatLevelClass}">
                        <span class="threat-score-number">${threat.threatScore}</span>
                        <span class="threat-score-label">/100</span>
                    </div>
                </div>
                
                <div style="margin-bottom: 1rem;">
                    <span class="threat-level-badge ${threatLevelClass}">${threat.threatLevel}</span>
                </div>
                
                ${threat.indicators.length > 0 ? `
                <div class="threat-indicators">
                    <h5>Threat Indicators</h5>
                    <ul class="threat-indicators-list">
                        ${threat.indicators.map(indicator => `<li class="threat-indicator">${indicator}</li>`).join('')}
                    </ul>
                </div>
                ` : ''}
                
                <div class="threat-recommendation">
                    <strong>Recommendation</strong>
                    ${threat.recommendation}
                </div>
            </div>
        `;
    }
    
    // IP GEOLOCATION (ENHANCED!)
    if (results.geolocation) {
        const geo = results.geolocation;
        
        // Ensure latitude and longitude are numbers
        const lat = parseFloat(geo.latitude);
        const lng = parseFloat(geo.longitude);
        const hasCoordinates = !isNaN(lat) && !isNaN(lng) && lat !== null && lng !== null;
        
        const mapsUrl = hasCoordinates ? 
            `https://www.google.com/maps/search/${lat},${lng}` : '';
        
        console.log('Latitude:', lat, 'Longitude:', lng, 'Has Coords:', hasCoordinates);
        
        html += `
            <div class="geolocation-card">
                <h4>🌍 Sender Location Details</h4>
                <div class="location-main">
                    <div class="location-flag">${getFlagEmoji(geo.country_code || '')}</div>
                    <div class="location-info">
                        <div class="location-country">${geo.country || 'Unknown'}</div>
                        <div class="location-city">${geo.city || 'Unknown'}, ${geo.region || 'N/A'}</div>
                    </div>
                </div>
                
                <div class="geolocation-grid">
                    <div class="geolocation-item">
                        <div class="geolocation-label">📍 City</div>
                        <div class="geolocation-value">${geo.city || 'Unknown'}</div>
                    </div>
                    <div class="geolocation-item">
                        <div class="geolocation-label">🏙️ Region</div>
                        <div class="geolocation-value">${geo.region || 'Unknown'}</div>
                    </div>
                    <div class="geolocation-item">
                        <div class="geolocation-label">🌐 Country</div>
                        <div class="geolocation-value">${geo.country_code || 'XX'}</div>
                    </div>
                    <div class="geolocation-item">
                        <div class="geolocation-label">📡 ISP</div>
                        <div class="geolocation-value">${geo.isp || 'Unknown'}</div>
                    </div>
                    <div class="geolocation-item">
                        <div class="geolocation-label">⏰ Timezone</div>
                        <div class="geolocation-value">${geo.timezone || 'Unknown'}</div>
                    </div>
                    <div class="geolocation-item">
                        <div class="geolocation-label">📐 Coordinates</div>
                        <div class="geolocation-value">${hasCoordinates ? lat.toFixed(4) + ', ' + lng.toFixed(4) : '🔍 Detecting...'}</div>
                    </div>
                </div>
                
                ${mapsUrl ? `<a href="${mapsUrl}" target="_blank" class="map-link">🗺️ View on Google Maps</a>` : '<div style="padding: 0.8rem; background: rgba(255, 165, 0, 0.1); border-radius: 6px; color: #ffa500; margin-top: 1rem;">📍 Precise coordinates will be shown when available</div>'}
                
                <div class="location-warning">
                    ⚠️ <strong>Location Accuracy:</strong> This geolocation is approximate based on IP address and may not be precise.
                </div>
            </div>
        `;
    }
    
    // IP REPUTATION (NEW!)
    if (results.reputation) {
        const rep = results.reputation;
        const abuseLevel = rep.abuseScore > 75 ? 'critical' : rep.abuseScore > 50 ? 'high' : rep.abuseScore > 25 ? 'medium' : 'low';
        const reputationPercent = rep.abuseScore;
        
        html += `
            <div class="reputation-card">
                <h4>⚠️ IP Reputation</h4>
                <div class="reputation-score-container">
                    <div class="reputation-score ${abuseLevel}">${rep.abuseScore}</div>
                    <div class="reputation-progress">
                        <div class="reputation-progress-bar" style="width: ${reputationPercent}%"></div>
                    </div>
                    <span style="color: var(--text-light); font-size: 0.9rem;">Abuse Score</span>
                </div>
                
                <div class="reputation-items">
                    <div class="reputation-item">
                        <div class="reputation-item-label">Total Reports</div>
                        <div class="reputation-item-value">${rep.totalReports}</div>
                    </div>
                    <div class="reputation-item">
                        <div class="reputation-item-label">Threat Type</div>
                        <div class="reputation-item-value">${rep.isTor ? '🔓 TOR Network' : rep.isVpn ? '🔐 VPN' : rep.isProxy ? '📡 Proxy' : '✓ Standard'}</div>
                    </div>
                </div>
                
                ${rep.isWhitelisted ? '<div class="reputation-whitelisted">✓ IP is Whitelisted</div>' : ''}
            </div>
        `;
    }
    
    // Sender Email
    if (results.senderEmail) {
        html += createResultCard('Sender Email', results.senderEmail);
    }
    
    // Sender IP
    if (results.senderIP) {
        html += createResultCard('Sender IP Address', results.senderIP, true);
    } else {
        html += createResultCard('Sender IP Address', 'No IP found in headers', false);
    }
    
    // Date
    if (results.date) {
        html += createResultCard('Email Date', results.date);
    }
    
    // Subject
    if (results.subject) {
        html += createResultCard('Subject', results.subject);
    }
    
    // Reply To
    if (results.replyTo) {
        html += createResultCard('Reply-To', results.replyTo);
    }
    
    // Authentication
    if (results.authentication.length > 0) {
        html += createResultCard('Authentication', results.authentication.join(' | '));
    }
    
    // Received Headers Summary
    if (results.receivedFrom.length > 0) {
        html += createResultCard('Received Headers', `${results.receivedFrom.length} header(s) found`);
    }
    
    resultsContent.innerHTML = html;
    resultsSection.style.display = 'block';
    resultsContent.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

// Convert country code to flag emoji
function getFlagEmoji(countryCode) {
    if (!countryCode || countryCode.length !== 2) return '🌐';
    
    const codePoints = countryCode
        .toUpperCase()
        .split('')
        .map(char => 127397 + char.charCodeAt());
    
    return String.fromCodePoint(...codePoints);
}

function createResultCard(title, value, isIP = false) {
    const tooltipText = isIP ? ' (Click to trace location)' : '';
    const clickHandler = isIP ? ` onclick="traceIP('${value}')" style="cursor: pointer; color: var(--primary-color);"` : '';
    
    return `
        <div class="result-card">
            <h3>${title}${isIP ? ' 📍' : ''}</h3>
            <p${clickHandler}>${value}</p>
            ${isIP ? '<small style="color: var(--text-light);">Click IP to get location info</small>' : ''}
        </div>
    `;
}

function traceIP(ip) {
    const message = `IP Address: ${ip}\n\nTo get detailed location and WHOIS information, you can use:\n- MaxMind GeoIP\n- IP2Location\n- WHOIS lookup tools\n\nThis would require API integration.`;
    alert(message);
    console.log(`Tracing IP: ${ip}`);
}

// Example email header (for testing)
function loadExampleHeader() {
    const exampleHeader = `From: sender@example.com
To: recipient@example.com
Subject: Example Email
Date: Mon, 28 Jan 2026 10:30:00 +0000
Reply-To: sender@example.com
Received: from mail.example.com ([192.168.1.100]) by mail.recipient.com with SMTP id abc123def456
	for <recipient@example.com>; Mon, 28 Jan 2026 10:30:00 +0000
Received: from [203.0.113.45] (helo=client.example.com) by mail.example.com with SMTP (Exim 4.92)
	for <recipient@example.com>; Mon, 28 Jan 2026 10:29:55 +0000
Authentication-Results: mail.recipient.com; spf=pass; dkim=pass; dmarc=pass
X-Originating-IP: [203.0.113.45]`;
    
    emailHeaderInput.value = exampleHeader;
}

// Add a sample button functionality
document.addEventListener('DOMContentLoaded', () => {
    console.log('Email Header Analyzer loaded successfully');
    loadHistory(); // Load history when page loads
});

