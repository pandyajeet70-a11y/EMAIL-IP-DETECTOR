import express from 'express';
import cors from 'cors';
import { initDatabase, addHistory, getHistory, deleteHistoryItem, clearHistory } from './database.js';

const app = express();
const PORT = 3000;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static('.')); // Serve static files from current directory

// Initialize database
await initDatabase();

// ==================== API ROUTES ====================

// GET all history
app.get('/api/history', async (req, res) => {
    try {
        const history = await getHistory();
        res.json({ success: true, history });
    } catch (error) {
        console.error('Error fetching history:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

// POST new history entry
app.post('/api/history', async (req, res) => {
    try {
        const entry = req.body;
        
        if (!entry.id || !entry.emailPreview || !entry.timestamp) {
            return res.status(400).json({ 
                success: false, 
                error: 'Missing required fields: id, emailPreview, timestamp' 
            });
        }

        const result = await addHistory(entry);
        res.json({ success: true, entry: result });
    } catch (error) {
        console.error('Error adding history:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

// DELETE specific history item
app.delete('/api/history/:id', async (req, res) => {
    try {
        const id = parseInt(req.params.id);
        const result = await deleteHistoryItem(id);
        res.json({ success: true, ...result });
    } catch (error) {
        console.error('Error deleting history:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

// DELETE all history
app.delete('/api/history', async (req, res) => {
    try {
        const result = await clearHistory();
        res.json({ success: true, ...result });
    } catch (error) {
        console.error('Error clearing history:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

// ==================== THREAT DETECTION ENDPOINTS ====================

// GET IP Geolocation
app.get('/api/geoip/:ip', async (req, res) => {
    try {
        const ip = req.params.ip;
        
        // Validate IP format
        if (!isValidIP(ip)) {
            return res.status(400).json({ success: false, error: 'Invalid IP address' });
        }

        // Fetch from ipapi.co (free, no key needed)
        const geoResponse = await fetch(`https://ipapi.co/${ip}/json/`);
        const geoData = await geoResponse.json();

        res.json({
            success: true,
            ip: ip,
            location: {
                country: geoData.country_name || 'Unknown',
                country_code: geoData.country_code || 'XX',
                city: geoData.city || 'Unknown',
                region: geoData.region || 'Unknown',
                latitude: geoData.latitude,
                longitude: geoData.longitude,
                isp: geoData.org || 'Unknown',
                timezone: geoData.timezone || 'Unknown'
            }
        });
    } catch (error) {
        console.error('Error fetching geolocation:', error);
        res.json({
            success: true,
            ip: req.params.ip,
            location: {
                country: 'Unable to fetch',
                city: 'Check internet connection',
                isp: 'N/A'
            },
            note: 'Geolocation service temporarily unavailable'
        });
    }
});

// GET IP Reputation
app.get('/api/reputation/:ip', async (req, res) => {
    try {
        const ip = req.params.ip;
        
        // Validate IP
        if (!isValidIP(ip)) {
            return res.status(400).json({ success: false, error: 'Invalid IP address' });
        }

        // Fetch from AbuseIPDB (free tier available)
        // Note: Free tier limited to 1000 requests/day without key
        // For production, add API key: https://www.abuseipdb.com/api
        const repResponse = await fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${ip}&maxAgeInDays=90`, {
            method: 'GET',
            headers: {
                'Accept': 'application/json'
            }
        });

        if (repResponse.ok) {
            const repData = await repResponse.json();
            
            res.json({
                success: true,
                ip: ip,
                reputation: {
                    abuseScore: repData.data?.abuseConfidenceScore || 0,
                    totalReports: repData.data?.totalReports || 0,
                    lastReportedAt: repData.data?.lastReportedAt || 'Never',
                    isWhitelisted: repData.data?.isWhitelisted || false,
                    isTor: repData.data?.isTor || false,
                    isVpn: repData.data?.isVpn || false,
                    isProxy: repData.data?.isProxy || false
                }
            });
        } else {
            // Fallback response
            res.json({
                success: true,
                ip: ip,
                reputation: {
                    abuseScore: 0,
                    totalReports: 0,
                    lastReportedAt: 'Unknown',
                    isWhitelisted: false,
                    note: 'Reputation service rate limited, use API key for production'
                }
            });
        }
    } catch (error) {
        console.error('Error fetching reputation:', error);
        res.json({
            success: true,
            ip: req.params.ip,
            reputation: {
                abuseScore: 0,
                totalReports: 0,
                note: 'Reputation check unavailable'
            }
        });
    }
});

// POST Analyze threat level
app.post('/api/analyze', async (req, res) => {
    try {
        const { emailData, geoData, reputationData } = req.body;

        if (!emailData) {
            return res.status(400).json({ success: false, error: 'Missing email data' });
        }

        const threatAnalysis = calculateThreatScore(emailData, geoData, reputationData);

        res.json({
            success: true,
            analysis: threatAnalysis
        });
    } catch (error) {
        console.error('Error analyzing threat:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

// Health check
app.get('/api/health', (req, res) => {
    res.json({ status: 'Server is running', timestamp: new Date().toISOString() });
});

// ==================== UTILITY FUNCTIONS ====================

// Validate IP address format
function isValidIP(ip) {
    const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
    if (!ipv4Regex.test(ip)) return false;
    
    const parts = ip.split('.');
    return parts.every(part => parseInt(part) <= 255);
}

// Calculate threat score based on multiple factors
function calculateThreatScore(emailData, geoData, reputationData) {
    let score = 0;
    let indicators = [];

    // 1. IP Reputation (0-40 points)
    if (reputationData?.abuseScore > 75) {
        score += 40;
        indicators.push('🔴 IP has high abuse score');
    } else if (reputationData?.abuseScore > 50) {
        score += 25;
        indicators.push('🟡 IP has moderate abuse score');
    } else if (reputationData?.abuseScore > 25) {
        score += 10;
        indicators.push('🟡 IP has low abuse score');
    }

    // 2. IP Reputation History (0-20 points)
    if (reputationData?.totalReports > 10) {
        score += 20;
        indicators.push('🔴 IP reported multiple times');
    } else if (reputationData?.totalReports > 0) {
        score += 10;
        indicators.push('🟡 IP has been reported');
    }

    // 3. Suspicious IP Types (0-15 points)
    if (reputationData?.isTor) {
        score += 15;
        indicators.push('⚠️ TOR/Proxy network detected');
    } else if (reputationData?.isVpn) {
        score += 10;
        indicators.push('⚠️ VPN detected');
    } else if (reputationData?.isProxy) {
        score += 8;
        indicators.push('⚠️ Proxy detected');
    }

    // 4. Email Authentication (0-15 points)
    if (!emailData.spf || emailData.spf.includes('fail')) {
        score += 10;
        indicators.push('🔴 SPF authentication failed');
    }
    if (!emailData.dkim || emailData.dkim.includes('fail')) {
        score += 3;
        indicators.push('🟡 DKIM authentication failed');
    }
    if (!emailData.dmarc || emailData.dmarc.includes('fail')) {
        score += 2;
        indicators.push('🟡 DMARC authentication failed');
    }

    // 5. Domain Mismatch (0-10 points)
    if (emailData.senderEmail && emailData.receivedFrom) {
        const senderDomain = emailData.senderEmail.split('@')[1];
        const receivedDomain = emailData.receivedFrom[0]?.match(/from ([^ \[]+)/)?.[1] || '';
        
        if (senderDomain !== receivedDomain && !receivedDomain.includes(senderDomain)) {
            score += 10;
            indicators.push('🔴 Sender domain mismatch with routing');
        }
    }

    // 6. Header Consistency (0-5 points)
    if (!emailData.date) {
        score += 5;
        indicators.push('⚠️ Missing date header');
    }
    if (!emailData.subject) {
        score += 3;
        indicators.push('⚠️ Missing subject header');
    }

    // Cap score at 100
    score = Math.min(score, 100);

    // Determine threat level
    let threatLevel = 'SAFE';
    let threatColor = 'green';
    let recommendation = '✅ Email appears legitimate';

    if (score >= 80) {
        threatLevel = 'CRITICAL';
        threatColor = 'red';
        recommendation = '🛑 BLOCK - High risk of malicious intent';
    } else if (score >= 60) {
        threatLevel = 'HIGH';
        threatColor = 'orange';
        recommendation = '⚠️ REVIEW - Possible phishing or fraud';
    } else if (score >= 40) {
        threatLevel = 'MEDIUM';
        threatColor = 'yellow';
        recommendation = '⚠️ CAUTION - Some suspicious indicators';
    } else if (score >= 20) {
        threatLevel = 'LOW';
        threatColor = 'lightblue';
        recommendation = '✓ LIKELY SAFE - Minor concerns';
    }

    return {
        threatScore: score,
        threatLevel: threatLevel,
        threatColor: threatColor,
        indicators: indicators,
        recommendation: recommendation,
        analysis: {
            ipReputation: reputationData,
            ipGeolocation: geoData,
            emailAuth: {
                spf: emailData.spf ? 'Present' : 'Missing',
                dkim: emailData.dkim ? 'Present' : 'Missing',
                dmarc: emailData.dmarc ? 'Present' : 'Missing'
            }
        }
    };
}

// 404 handler
app.use((req, res) => {
    res.status(404).json({ error: 'Route not found' });
});

// Error handler
app.use((err, req, res, next) => {
    console.error('Server error:', err);
    res.status(500).json({ error: 'Internal server error', message: err.message });
});

// Catch-all route - serve index.html for any undefined routes
app.use((req, res) => {
    res.sendFile('./index.html', { root: '.' });
});

// Start server
app.listen(PORT, () => {
    console.log(`
    ╔═══════════════════════════════════════╗
    ║   IPDetect Pro Backend Server         ║
    ║   Running on http://localhost:${PORT}    ║
    ╚═══════════════════════════════════════╝
    
    Available endpoints:
    GET    /api/history      - Get all search history
    POST   /api/history      - Add new history entry
    DELETE /api/history/:id  - Delete specific history
    DELETE /api/history      - Clear all history
    GET    /api/health       - Health check
    `);
});

// Graceful shutdown
process.on('SIGINT', () => {
    console.log('\nShutting down server...');
    process.exit(0);
});
