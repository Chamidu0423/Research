import { useState, useEffect } from 'react';
import './index.css';

function App() {
  const [extensions, setExtensions] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedExt, setSelectedExt] = useState(null);
  const [scanResult, setScanResult] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState(null);

  // States for Home View & Bulk Scan
  const [view, setView] = useState('home'); // 'home' | 'details'
  const [bulkScanStatus, setBulkScanStatus] = useState('idle'); // 'idle' | 'scanning' | 'done'
  const [currentScanItem, setCurrentScanItem] = useState('');
  const [scanProgress, setScanProgress] = useState(0);
  const [overallRisk, setOverallRisk] = useState('safe');
  const [riskyExtensions, setRiskyExtensions] = useState([]);
  const [reviewPopup, setReviewPopup] = useState(null);

  // Pre-Install / Custom Path / Archive Scanner
  const [customPathInput, setCustomPathInput] = useState('');
  const [customPathScanning, setCustomPathScanning] = useState(false);
  const [customPathError, setCustomPathError] = useState(null);

  // Canary Dynamic Honey-Cookie Sandbox state
  const [canaryResult, setCanaryResult] = useState(null);
  const [canaryTesting, setCanaryTesting] = useState(false);

  useEffect(() => {
    fetchExtensions();
  }, []);

  const fetchExtensions = () => {
    setLoading(true);
    fetch('http://localhost:3001/api/extensions')
      .then(res => res.json())
      .then(data => {
        if (data.error) throw new Error(data.error);
        const sorted = (data.extensions || []).sort((a, b) => a.name.localeCompare(b.name));
        setExtensions(sorted);
        setLoading(false);
      })
      .catch(err => {
        setError(err.message);
        setLoading(false);
      });
  };

  const handleScan = async (ext) => {
    setView('details');
    setSelectedExt(ext);
    setScanning(true);
    setScanResult(null);
    setCanaryResult(null);
    try {
      const res = await fetch('http://localhost:3001/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          extPath: ext.path,
          previousVersionPath: ext.previousVersionPath 
        })
      });
      const data = await res.json();
      setScanResult(data);
    } catch (err) {
      console.error(err);
    }
    setScanning(false);
  };

  const handleCustomPathScan = async (e) => {
    e.preventDefault();
    if (!customPathInput.trim()) return;

    setCustomPathScanning(true);
    setCustomPathError(null);
    setCanaryResult(null);
    try {
      const res = await fetch('http://localhost:3001/api/scan-custom', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ customPath: customPathInput.trim() })
      });
      const data = await res.json();
      if (data.error) {
        setCustomPathError(data.error);
      } else {
        setSelectedExt(data.extension);
        setScanResult(data.analysis);
        setView('details');
      }
    } catch (err) {
      setCustomPathError(err.message);
    }
    setCustomPathScanning(false);
  };

  const handleCanaryTest = async () => {
    if (!selectedExt) return;
    setCanaryTesting(true);
    setCanaryResult(null);
    try {
      const res = await fetch('http://localhost:3001/api/canary-verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ extPath: selectedExt.path })
      });
      const data = await res.json();
      setCanaryResult(data);
    } catch (err) {
      console.error(err);
    }
    setCanaryTesting(false);
  };

  const handleBulkScan = async () => {
    setBulkScanStatus('scanning');
    setScanProgress(0);
    setRiskyExtensions([]);
    let maxRiskScore = 0;
    const foundRisky = [];

    for (let i = 0; i < extensions.length; i++) {
      const ext = extensions[i];
      setCurrentScanItem(ext.name);
      
      try {
        const res = await fetch('http://localhost:3001/api/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ 
            extPath: ext.path,
            previousVersionPath: ext.previousVersionPath 
          })
        });
        const data = await res.json();
        
        if (data.riskScore > maxRiskScore) {
          maxRiskScore = data.riskScore;
        }
        if (data.riskScore >= 40) {
          foundRisky.push({ ext, data });
        }
      } catch (err) {
        console.error(err);
      }
      setScanProgress(Math.round(((i + 1) / extensions.length) * 100));
    }

    setRiskyExtensions(foundRisky);
    if (maxRiskScore >= 70) setOverallRisk('critical');
    else if (maxRiskScore >= 40) setOverallRisk('warning');
    else setOverallRisk('safe');

    setBulkScanStatus('done');
  };

  const getRiskClass = (level) => {
    if (level === 'Critical') return 'critical';
    if (level === 'High' || level === 'Medium') return 'warning';
    return 'safe';
  };

  const getFindingIcon = (type) => {
    if (type === 'Critical') return 'error';
    if (type === 'Warning') return 'warning';
    return 'info';
  };

  return (
    <div className="m3-layout">
      {/* Sidebar */}
      <nav className="m3-sidebar">
        <div className="m3-sidebar-header">
          <span className="material-symbols-outlined">security</span>
          <h2>Mystique</h2>
        </div>
        
        <div className="m3-ext-list">
          <div 
            className={`m3-nav-item ${view === 'home' ? 'active' : ''}`}
            onClick={() => setView('home')}
            style={{ marginBottom: '16px' }}
          >
            <span className="material-symbols-outlined" style={{ marginRight: '12px' }}>home</span>
            <div className="m3-nav-item-content">
              <span className="m3-ext-name">Dashboard</span>
            </div>
          </div>

          <div className="m3-nav-title">Installed Extensions ({extensions.length})</div>
          
          {loading ? (
            <div className="m3-loader-container" style={{ padding: '24px' }}>
               <div className="m3-spinner" style={{ width: '32px', height: '32px', borderWidth: '3px' }}></div>
            </div>
          ) : (
            extensions.map(ext => (
              <div 
                key={`${ext.id}-${ext.profile}`} 
                className={`m3-nav-item ${selectedExt?.id === ext.id && selectedExt?.profile === ext.profile ? 'active' : ''}`}
                onClick={() => handleScan(ext)}
              >
                {ext.icon ? (
                  <img src={ext.icon} className="m3-ext-icon-small" alt="" />
                ) : (
                  <span className="material-symbols-outlined m3-ext-icon-small" style={{ fontSize: '24px' }}>extension</span>
                )}
                <div className="m3-nav-item-content" style={{ display: 'flex', flexDirection: 'column', gap: '2px', overflow: 'hidden' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <span className="m3-ext-name" title={ext.name}>{ext.name}</span>
                    {ext.isSideloaded && (
                      <span className="m3-badge-sideloaded" title="Unpacked / Developer Sideloaded">Sideloaded</span>
                    )}
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '11px', color: 'var(--md-sys-color-on-surface-variant)' }}>
                    <span>v{ext.version}</span>
                    {ext.profile && <span className="m3-badge-profile">{ext.profile}</span>}
                  </div>
                </div>
              </div>
            ))
          )}
        </div>
      </nav>

      {/* Main Content */}
      <main className="m3-main">
        <header className="m3-topbar">
          <h1>Security Dashboard</h1>
        </header>

        <div className="m3-page-content">
          {error && <div className="m3-finding-item critical"><div className="m3-finding-msg">{error}</div></div>}

          {view === 'home' ? (
            <div className="m3-home-view">
              <div className={`m3-shield-container ${bulkScanStatus === 'scanning' ? 'scanning' : ''} ${bulkScanStatus === 'done' ? overallRisk : ''}`}>
                <div className="m3-shield-pulse"></div>
                <span className="material-symbols-outlined m3-shield-icon">
                  {bulkScanStatus === 'scanning' ? 'radar' : (overallRisk === 'safe' ? 'security' : 'gpp_bad')}
                </span>
              </div>
              
              <h2 className="m3-home-status">
                {bulkScanStatus === 'idle' && "System Ready for Scan"}
                {bulkScanStatus === 'scanning' && "Scanning Extensions across Profiles..."}
                {bulkScanStatus === 'done' && overallRisk === 'safe' && "Your Browser Extensions are Protected"}
                {bulkScanStatus === 'done' && overallRisk !== 'safe' && `${riskyExtensions.length} Risky Extension(s) Flagged!`}
              </h2>

              {bulkScanStatus === 'scanning' ? (
                <div className="m3-scan-progress-container">
                  <div className="m3-scan-text">Analyzing: {currentScanItem}</div>
                  <div className="m3-progress-bar-bg">
                    <div className="m3-progress-bar-fill" style={{ width: `${scanProgress}%` }}></div>
                  </div>
                  <div className="m3-scan-text" style={{ textAlign: 'right' }}>{scanProgress}%</div>
                </div>
              ) : (
                <button className="m3-btn-primary" onClick={handleBulkScan}>
                  <span className="material-symbols-outlined">search</span>
                  Run Full System Scan ({extensions.length} Extensions)
                </button>
              )}

              {/* Pre-Install / Custom Path / Archive Scanner Card */}
              <div className="m3-preinstall-card">
                <h3>
                  <span className="material-symbols-outlined" style={{ color: 'var(--md-sys-color-primary)' }}>rule_folder</span>
                  Pre-Install / Unpacked & Archive (.zip/.crx) Scanner
                </h3>
                <p>
                  Audit downloaded 3rd-party extensions, unpacked directories, or <code>.zip</code> / <code>.crx</code> packages for cookie stealers, token exfiltration, and C2 sinks <em>before</em> loading them into Chrome.
                </p>
                <form className="m3-preinstall-form" onSubmit={handleCustomPathScan}>
                  <input 
                    type="text" 
                    className="m3-input-text" 
                    placeholder="e.g. C:\Downloads\my-extension or package.zip / .crx path"
                    value={customPathInput}
                    onChange={(e) => setCustomPathInput(e.target.value)}
                  />
                  <button type="submit" className="m3-btn-secondary" disabled={customPathScanning}>
                    {customPathScanning ? "Analyzing..." : "Pre-Audit Path"}
                  </button>
                </form>
                {customPathError && (
                  <div style={{ marginTop: '12px', color: 'var(--md-sys-color-error)', fontSize: '13px' }}>
                    {customPathError}
                  </div>
                )}
              </div>

              {bulkScanStatus === 'done' && riskyExtensions.length > 0 && (
                <div className="m3-risky-summary">
                  <h3>Action Required</h3>
                  {riskyExtensions.map((r, i) => (
                    <div key={i} className="m3-risky-item" onClick={() => setReviewPopup({ ext: r.ext, result: r.data })}>
                      {r.ext.icon ? (
                        <img src={r.ext.icon} className="m3-ext-icon-medium" alt="" />
                      ) : (
                        <span className="material-symbols-outlined m3-ext-icon-medium" style={{ color: 'var(--md-sys-color-error)' }}>warning</span>
                      )}
                      <div style={{ flex: 1 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                          <strong>{r.ext.name}</strong>
                          {r.ext.isSideloaded && <span className="m3-badge-sideloaded">Sideloaded</span>}
                        </div>
                        <div style={{ fontSize: '13px', color: 'var(--md-sys-color-on-surface-variant)' }}>
                          Score: {r.data.riskScore} | Profile: {r.ext.profile}
                        </div>
                      </div>
                      <button className="m3-btn-secondary">Review</button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ) : !selectedExt ? (
            <div className="m3-placeholder">
              <span className="material-symbols-outlined" style={{ fontSize: '64px', color: '#cbd5e1', marginBottom: '16px' }}>extension</span>
              <p>Select an extension to analyze its security profile</p>
            </div>
          ) : (
            <>
              <div className="m3-card m3-ext-header-card">
                <div className="m3-ext-title-row">
                  {selectedExt.icon ? (
                    <img src={selectedExt.icon} className="m3-ext-icon-large" alt="" />
                  ) : (
                    <span className="material-symbols-outlined m3-ext-icon-large">extension</span>
                  )}
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                      <h2>{selectedExt.name}</h2>
                      <span className="m3-badge">v{selectedExt.version}</span>
                      {selectedExt.isSideloaded && (
                        <span className="m3-badge-sideloaded">Sideloaded / Unverified</span>
                      )}
                      {selectedExt.profile && (
                        <span className="m3-badge-profile">Profile: {selectedExt.profile}</span>
                      )}
                    </div>
                  </div>
                </div>
                {selectedExt.description && (
                  <p className="m3-ext-desc">{selectedExt.description}</p>
                )}
                <div className="m3-ext-id">
                  <span className="material-symbols-outlined" style={{ fontSize: '18px', marginRight: '6px', verticalAlign: 'middle' }}>fingerprint</span>
                  ID: <span>{selectedExt.id}</span> | Path: <span style={{ fontSize: '12px', fontFamily: 'monospace' }}>{selectedExt.path}</span>
                </div>
              </div>

              {/* Dynamic Canary Honey-Cookie Sandbox Card */}
              <div className="m3-canary-card">
                <div className="m3-canary-header">
                  <div className="m3-canary-title">
                    <span className="material-symbols-outlined" style={{ color: '#7c3aed' }}>pest_control</span>
                    Canary (Honey-Cookie) Dynamic Sandbox
                  </div>
                  <span className="m3-canary-badge">Behavioral Evasion Verification</span>
                </div>
                <p style={{ fontSize: '13px', color: '#4c1d95', marginBottom: '10px' }}>
                  Inject an isolated high-entropy Honey-Cookie into a headless Chrome sandbox to trap heavily obfuscated or encrypted cookie stealers bypassing static AST filters.
                </p>
                <button className="m3-canary-btn" onClick={handleCanaryTest} disabled={canaryTesting}>
                  <span className="material-symbols-outlined" style={{ fontSize: '18px' }}>play_circle</span>
                  {canaryTesting ? "Deploying Honey-Cookie Sandbox..." : "Run Canary Honey-Cookie Verification"}
                </button>
                {canaryResult && (
                  <div style={{ marginTop: '14px', paddingTop: '12px', borderTop: '1px solid #ddd6fe', fontSize: '13px' }}>
                    {canaryResult.error ? (
                      <div style={{ color: 'var(--md-sys-color-error)', fontWeight: '500' }}>
                        {canaryResult.error}
                      </div>
                    ) : (
                      <>
                        <div><strong>Injected Canary Honey-Token:</strong></div>
                        <div className="m3-canary-token">{canaryResult.canaryToken}</div>
                        <div style={{
                          marginTop: '8px',
                          padding: '10px 12px',
                          borderRadius: '10px',
                          backgroundColor: canaryResult.canaryLeaked ? '#fee2e2' : '#dcfce7',
                          color: canaryResult.canaryLeaked ? '#991b1b' : '#166534',
                          fontWeight: '600'
                        }}>
                          {canaryResult.verdict}
                        </div>
                        {canaryResult.leakedDetails && canaryResult.leakedDetails.length > 0 && (
                          <div style={{ marginTop: '8px', display: 'flex', flexDirection: 'column', gap: '6px' }}>
                            {canaryResult.leakedDetails.map((leak, idx) => (
                              <div key={idx} style={{ background: '#fff1f2', border: '1px solid #fecdd3', padding: '8px 10px', borderRadius: '8px', fontSize: '12px', color: '#881337' }}>
                                <div><strong>[{leak.encoding}]</strong> {leak.method} → <code>{leak.url}</code></div>
                                <div style={{ fontFamily: 'monospace', marginTop: '2px', opacity: 0.85 }}>Payload: {leak.snippet}</div>
                              </div>
                            ))}
                          </div>
                        )}
                      </>
                    )}
                  </div>
                )}
              </div>

              {scanning ? (
                <div className="m3-loader-container">
                  <div className="m3-spinner"></div>
                  <p style={{ color: '#475569', fontSize: '18px' }}>Performing AST Scope Taint & Endpoint Intelligence...</p>
                </div>
              ) : scanResult ? (
                <>
                  {/* Delta Analysis Banner */}
                  {scanResult.deltaAnalysis && (
                    <div className="m3-delta-banner">
                      <span className="material-symbols-outlined">update</span>
                      <div>
                        <div className="m3-delta-title">Silent Update Delta Detected</div>
                        <div className="m3-delta-desc">
                          Version <strong>v{scanResult.deltaAnalysis.newVersion}</strong> introduced {scanResult.deltaAnalysis.newPermissions.length} new sensitive permission(s) compared to previous version (v{scanResult.deltaAnalysis.previousVersion}).
                        </div>
                      </div>
                    </div>
                  )}

                  <div className="m3-dashboard-grid">
                    <div className={`m3-score-card ${getRiskClass(scanResult.riskLevel)}`}>
                      <div className="m3-score-label">Risk Score</div>
                      <div className="m3-score-value">{scanResult.riskScore}</div>
                      <div className="m3-score-level">{scanResult.riskLevel}</div>
                    </div>

                    <div className="m3-card m3-stats-card" style={{ marginBottom: 0 }}>
                      <h3>Analysis Statistics</h3>
                      
                      <div className="m3-stat-row">
                        <span className="material-symbols-outlined">folder_open</span>
                        <div className="m3-stat-text">
                          <span>Total JS Files</span>
                          <strong>{scanResult.totalJsFiles}</strong>
                        </div>
                      </div>
                      
                      <div className="m3-stat-row">
                        <span className="material-symbols-outlined">code_blocks</span>
                        <div className="m3-stat-text">
                          <span>Files AST Deep-Analyzed</span>
                          <strong>{scanResult.filesScanned}</strong>
                        </div>
                      </div>
                    </div>
                  </div>

                  {scanResult.permissions && scanResult.permissions.length > 0 && (
                    <div className="m3-card m3-permissions-card">
                      <h3>Requested Permissions</h3>
                      <div className="m3-chips-container">
                        {scanResult.permissions.map((p, i) => {
                          const isRisky = p.includes('cookies') || p.includes('http') || p.includes('webRequest') || p.includes('<all_urls>') || p === 'nativeMessaging' || p === 'debugger';
                          return (
                            <span key={i} className={`m3-chip ${isRisky ? 'risky-chip' : ''}`}>
                              {p}
                            </span>
                          );
                        })}
                      </div>
                    </div>
                  )}

                  <div className="m3-card m3-findings-card">
                    <h3>Detailed Findings & Verified Taint Flows</h3>
                    
                    {scanResult.findings.length === 0 ? (
                      <div className="m3-finding-item safe" style={{ backgroundColor: '#c4eed0', borderColor: '#c4eed0', flexDirection: 'row', alignItems: 'center', gap: '12px' }}>
                        <span className="material-symbols-outlined" style={{ color: '#0d3b1f' }}>check_circle</span>
                        <span style={{ color: '#0d3b1f', fontWeight: '500' }}>No suspicious data flows, exfiltration sinks, or risky permissions detected.</span>
                      </div>
                    ) : (
                      <div className="m3-findings-list">
                        {scanResult.findings.map((f, i) => (
                          <div key={i} className={`m3-finding-item ${f.type.toLowerCase()}`}>
                            <div className="m3-finding-header">
                              <span className="material-symbols-outlined m3-finding-icon">
                                {getFindingIcon(f.type)}
                              </span>
                              <span className="m3-finding-msg">{f.msg}</span>
                            </div>
                            
                            {f.details && (
                              <div className="m3-finding-details">
                                {f.details.map((d, j) => (
                                  <div key={j} className="m3-detail-row">
                                    <span className="m3-detail-file">{d.file}</span>: {d.msg}
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </>
              ) : null}
            </>
          )}
        </div>
      </main>

      {/* Review Modal Popup */}
      {reviewPopup && (
        <div className="m3-modal-overlay" onClick={() => setReviewPopup(null)}>
          <div className="m3-modal-content m3-page-content" onClick={e => e.stopPropagation()}>
            <div className="m3-modal-header">
              <h2>{reviewPopup.ext.name}</h2>
              <button className="material-symbols-outlined m3-modal-close" onClick={() => setReviewPopup(null)}>close</button>
            </div>
            
            <div className="m3-dashboard-grid" style={{ marginTop: '24px' }}>
              <div className={`m3-score-card ${getRiskClass(reviewPopup.result.riskLevel)}`}>
                <div className="m3-score-label">Risk Score</div>
                <div className="m3-score-value">{reviewPopup.result.riskScore}</div>
                <div className="m3-score-level">{reviewPopup.result.riskLevel}</div>
              </div>
              
              <div className="m3-card m3-stats-card" style={{ marginBottom: 0 }}>
                <h3>Analysis Statistics</h3>
                <div className="m3-stat-row">
                  <span className="material-symbols-outlined">folder_open</span>
                  <div className="m3-stat-text">
                    <span>Total JS Files</span>
                    <strong>{reviewPopup.result.totalJsFiles}</strong>
                  </div>
                </div>
                <div className="m3-stat-row">
                  <span className="material-symbols-outlined">code_blocks</span>
                  <div className="m3-stat-text">
                    <span>Files AST Deep-Analyzed</span>
                    <strong>{reviewPopup.result.filesScanned}</strong>
                  </div>
                </div>
              </div>
            </div>

            <div className="m3-card m3-findings-card" style={{ marginTop: '24px' }}>
              <h3>Detailed Findings</h3>
              {reviewPopup.result.findings.length === 0 ? (
                <div className="m3-finding-item safe" style={{ backgroundColor: '#c4eed0', borderColor: '#c4eed0', flexDirection: 'row', alignItems: 'center', gap: '12px' }}>
                  <span className="material-symbols-outlined" style={{ color: '#0d3b1f' }}>check_circle</span>
                  <span style={{ color: '#0d3b1f', fontWeight: '500' }}>No suspicious data flows or risky permissions detected.</span>
                </div>
              ) : (
                <div className="m3-findings-list">
                  {reviewPopup.result.findings.map((f, i) => (
                    <div key={i} className={`m3-finding-item ${f.type.toLowerCase()}`}>
                      <div className="m3-finding-header">
                        <span className="material-symbols-outlined m3-finding-icon">
                          {getFindingIcon(f.type)}
                        </span>
                        <span className="m3-finding-msg">{f.msg}</span>
                      </div>
                      
                      {f.details && (
                        <div className="m3-finding-details">
                          {f.details.map((d, j) => (
                            <div key={j} className="m3-detail-row">
                              <span className="m3-detail-file">{d.file}</span>: {d.msg}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
