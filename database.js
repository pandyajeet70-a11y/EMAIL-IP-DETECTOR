import sqlite3 from 'sqlite3';
import { fileURLToPath } from 'url';
import { dirname } from 'path';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const DB_PATH = `${__dirname}/search_history.db`;

let db;

export function initDatabase() {
    return new Promise((resolve, reject) => {
        db = new sqlite3.Database(DB_PATH, (err) => {
            if (err) {
                console.error('Error opening database:', err);
                reject(err);
            } else {
                console.log('Connected to SQLite database');
                createTable();
                resolve();
            }
        });
    });
}

function createTable() {
    db.run(`
        CREATE TABLE IF NOT EXISTS search_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            entry_id INTEGER UNIQUE,
            email_preview TEXT NOT NULL,
            sender_ip TEXT,
            timestamp TEXT NOT NULL,
            full_header TEXT NOT NULL,
            threat_score INTEGER DEFAULT 0,
            threat_level TEXT DEFAULT 'UNKNOWN',
            threat_indicators TEXT,
            geolocation TEXT,
            reputation TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    `, (err) => {
        if (err) {
            console.error('Error creating table:', err);
        } else {
            console.log('Search history table ready');
        }
    });
}

export function addHistory(entry) {
    return new Promise((resolve, reject) => {
        db.run(
            `INSERT INTO search_history (entry_id, email_preview, sender_ip, timestamp, full_header, threat_score, threat_level, threat_indicators, geolocation, reputation)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [
                entry.id,
                entry.emailPreview,
                entry.senderIP,
                entry.timestamp,
                entry.fullHeader,
                entry.threatScore || 0,
                entry.threatLevel || 'UNKNOWN',
                JSON.stringify(entry.threatIndicators || []),
                JSON.stringify(entry.geolocation || {}),
                JSON.stringify(entry.reputation || {})
            ],
            function(err) {
                if (err) {
                    console.error('Error adding history:', err);
                    reject(err);
                } else {
                    resolve({ id: this.lastID, ...entry });
                }
            }
        );
    });
}

export function getHistory() {
    return new Promise((resolve, reject) => {
        db.all(
            `SELECT entry_id as id, email_preview as emailPreview, sender_ip as senderIP, 
                    timestamp, full_header as fullHeader, threat_score as threatScore,
                    threat_level as threatLevel, threat_indicators as threatIndicators,
                    geolocation, reputation
             FROM search_history 
             ORDER BY created_at DESC 
             LIMIT 20`,
            (err, rows) => {
                if (err) {
                    console.error('Error fetching history:', err);
                    reject(err);
                } else {
                    const parsedRows = (rows || []).map(row => ({
                        ...row,
                        threatIndicators: row.threatIndicators ? JSON.parse(row.threatIndicators) : [],
                        geolocation: row.geolocation ? JSON.parse(row.geolocation) : {},
                        reputation: row.reputation ? JSON.parse(row.reputation) : {}
                    }));
                    resolve(parsedRows);
                }
            }
        );
    });
}

export function deleteHistoryItem(entryId) {
    return new Promise((resolve, reject) => {
        db.run(
            `DELETE FROM search_history WHERE entry_id = ?`,
            [entryId],
            function(err) {
                if (err) {
                    console.error('Error deleting history:', err);
                    reject(err);
                } else {
                    resolve({ deleted: true });
                }
            }
        );
    });
}

export function clearHistory() {
    return new Promise((resolve, reject) => {
        db.run(
            `DELETE FROM search_history`,
            function(err) {
                if (err) {
                    console.error('Error clearing history:', err);
                    reject(err);
                } else {
                    resolve({ cleared: true, deletedRows: this.changes });
                }
            }
        );
    });
}

export function closeDatabase() {
    return new Promise((resolve, reject) => {
        db.close((err) => {
            if (err) {
                reject(err);
            } else {
                console.log('Database connection closed');
                resolve();
            }
        });
    });
}
