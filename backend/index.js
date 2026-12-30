const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const os = require('os');
const http = require('http');
const AdmZip = require('adm-zip');
const puppeteer = require('puppeteer-core');
const parser = require('@babel/parser');
const traverse = require('@babel/traverse').default;
const notifier = require('node-notifier');

const app = express();

// Secure CORS configuration: Restrict to frontend origin
const allowedOrigins = ['http://localhost:5173', 'http://127.0.0.1:5173'];
app.use(cors({
    origin: function(origin, callback) {
        if (!origin || allowedOrigins.includes(origin)) {
            callback(null, true);
        } else {
            callback(new Error('Blocked by CORS policy: Origin unauthorized.'));
        }
    },
    credentials: true
}));

app.use(express.json());

const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
const CHROME_USER_DATA_PATH = path.join(localAppData, 'Google', 'Chrome', 'User Data');
const CHROME_EXE_PATH = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";

// --------------------------------------------------------------------------
// AST & String Analysis Helpers
// --------------------------------------------------------------------------

// Constant Folding: Statically evaluate binary string concatenations (e.g., 'ch' + 'rome')
function evaluateBinaryString(node) {
    if (!node) return null;
    if (node.type === 'StringLiteral') return node.value;
    if (node.type === 'BinaryExpression' && node.operator === '+') {
        const left = evaluateBinaryString(node.left);
        const right = evaluateBinaryString(node.right);
        if (left !== null && right !== null) return left + right;
    }
    return null;
}

// Extract canonical dot-separated member chain with constant-folding de-obfuscation
function getMemberChain(node) {
    if (!node) return '';
    if (node.type === 'Identifier') return node.name;
    if (node.type === 'ThisExpression') return 'this';
    if (node.type === 'MemberExpression') {
        const obj = getMemberChain(node.object);
        if (node.computed) {
            if (node.property.type === 'StringLiteral') {
                return obj ? `${obj}.${node.property.value}` : node.property.value;
            }
            if (node.property.type === 'BinaryExpression') {
                const evalResult = evaluateBinaryString(node.property);
                if (evalResult) {
                    return obj ? `${obj}.${evalResult}` : evalResult;
                }
            }
            return '';
        } else if (node.property && node.property.type === 'Identifier') {
            return obj ? `${obj}.${node.property.name}` : node.property.name;
        }
    }
    return '';
}

// Shannon Entropy calculation for obfuscation and packed string detection
function calculateEntropy(str) {
    if (!str || str.length === 0) return 0;
    const len = str.length;
    const freqs = {};
    for (let i = 0; i < len; i++) {
        const c = str[i];
        freqs[c] = (freqs[c] || 0) + 1;
    }
    let entropy = 0;
    for (const count of Object.values(freqs)) {
        const p = count / len;
        entropy -= p * Math.log2(p);
    }
    return entropy;
}

// Sensitive Source Classifier: Unwraps AwaitExpression and CallExpression for MV3 async/await
function unwrapAndCheckSource(node) {
    if (!node) return null;
    if (node.type === 'AwaitExpression') {
        return unwrapAndCheckSource(node.argument);
    }
    if (node.type === 'CallExpression') {
        return isSensitiveSource(node.callee);
    }
    return isSensitiveSource(node);
}

function isSensitiveSource(node) {
    if (!node) return null;
    const chain = getMemberChain(node);
    if (!chain) return null;

    // Cookie sources
    if (chain === 'document.cookie' || chain.endsWith('.document.cookie')) {
        return { type: 'cookie', name: 'document.cookie', chain };
    }
    if (chain === 'chrome.cookies' || chain.startsWith('chrome.cookies.') || 
        chain === 'browser.cookies' || chain.startsWith('browser.cookies.') ||
        chain.endsWith('.chrome.cookies') || chain.endsWith('.browser.cookies')) {
        return { type: 'cookie', name: 'chrome.cookies API', chain };
    }

    // Modern Session Token Sources (localStorage / sessionStorage)
    if (chain === 'localStorage' || chain.startsWith('localStorage.') || chain.endsWith('.localStorage') ||
        chain === 'sessionStorage' || chain.startsWith('sessionStorage.') || chain.endsWith('.sessionStorage')) {
        return { type: 'storage_token', name: `${chain.includes('localStorage') ? 'localStorage' : 'sessionStorage'} token access`, chain };
    }

    // Chrome DevTools Protocol Debugger (Cookie Extraction without cookies permission)
    if (chain.includes('chrome.debugger') || chain.includes('browser.debugger')) {
        return { type: 'debugger', name: 'chrome.debugger (CDP Cookie Interception)', chain };
    }

    return null;
}

// Network / Exfiltration Sink Classifier
function checkSink(node) {
    if (!node) return null;

    if (node.type === "NewExpression") {
        const chain = getMemberChain(node.callee);
        if (chain === "XMLHttpRequest" || chain.endsWith(".XMLHttpRequest")) return { type: 'xhr', name: "new XMLHttpRequest()", chain };
        if (chain === "WebSocket" || chain.endsWith(".WebSocket")) return { type: 'websocket', name: "new WebSocket()", chain };
        if (chain === "Image" || chain.endsWith(".Image")) return { type: 'image_beacon', name: "new Image() (Sneaky Beacon Sink)", chain };
    }

    if (node.type === "CallExpression") {
        const chain = getMemberChain(node.callee);
        
        if (chain === "fetch" || chain.endsWith(".fetch")) {
            return { type: 'fetch', name: chain, chain };
        }
        if (chain === "navigator.sendBeacon" || chain.endsWith(".sendBeacon")) {
            return { type: 'beacon', name: "navigator.sendBeacon", chain };
        }
        if (chain === "chrome.runtime.sendNativeMessage" || chain.endsWith("runtime.sendNativeMessage")) {
            return { type: 'native_messaging', name: "chrome.runtime.sendNativeMessage (Native OS Sink)", chain };
        }
        if (chain === "chrome.runtime.sendMessage" || chain.endsWith("runtime.sendMessage")) {
            return { type: 'ipc', name: "chrome.runtime.sendMessage (Extension IPC)", chain };
        }
        if (chain === "chrome.tabs.create" || chain.endsWith("tabs.create")) {
            return { type: 'navigation', name: "chrome.tabs.create (Tab Navigation Sink)", chain };
        }
        if (chain === "chrome.windows.create" || chain.endsWith("windows.create")) {
            return { type: 'navigation', name: "chrome.windows.create (Window Navigation Sink)", chain };
        }
        if (chain.endsWith(".send") || chain.endsWith(".open")) {
            return { type: 'xhr_method', name: chain, chain };
        }
    }

    return null;
}

// Extract string from AST node, resolving variable Identifiers via Scope Binding
function resolveUrlString(argNode, scope, depth = 0) {
    if (!argNode || depth > 3) return '';
    if (argNode.type === 'StringLiteral') return argNode.value;
    if (argNode.type === 'TemplateLiteral') return argNode.quasis.map(q => q.value.raw).join('');
    if (argNode.type === 'BinaryExpression' && argNode.operator === '+') {
        const left = resolveUrlString(argNode.left, scope, depth + 1);
        const right = resolveUrlString(argNode.right, scope, depth + 1);
        return left + right;
    }
    if (argNode.type === 'Identifier' && scope) {
        const binding = scope.getBinding(argNode.name);
        if (binding && binding.path && binding.path.isVariableDeclarator() && binding.path.node.init) {
            return resolveUrlString(binding.path.node.init, binding.path.scope, depth + 1);
        }
    }
    return '';
}

// Destination Endpoint Intelligence: Detects Telegram Bots, Discord Webhooks, Public C2s, and Raw IPs
function inspectDestinationEndpoint(argNode, scope) {
    const urlStr = resolveUrlString(argNode, scope);
    if (!urlStr) return null;

    const lower = urlStr.toLowerCase();
    if (lower.includes('api.telegram.org')) {
        return { isMaliciousC2: true, threat: 'Telegram Bot API Exfiltration', url: urlStr };
    }
    if (lower.includes('discord.com/api/webhooks') || lower.includes('discordapp.com/api/webhooks')) {
        return { isMaliciousC2: true, threat: 'Discord Webhook Exfiltration', url: urlStr };
    }
    if (lower.includes('webhook.site') || lower.includes('pipedream.net') || lower.includes('requestbin.')) {
        return { isMaliciousC2: true, threat: 'Public Webhook C2 Sink (webhook.site/pipedream)', url: urlStr };
    }
    
    const rawIpMatch = lower.match(/https?:\/\/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
    if (rawIpMatch && !rawIpMatch[1].startsWith('127.') && rawIpMatch[1] !== '0.0.0.0') {
        return { isMaliciousC2: true, threat: `Raw IP Command & Control (${rawIpMatch[1]})`, url: urlStr };
    }
    
    if (lower.match(/[?&](cookie|c|token|auth|key|session)=/)) {
        return { isMaliciousC2: false, isSuspiciousParam: true, threat: 'Sensitive query parameter leak in URL', url: urlStr };
    }

    return null;
}

// Shared helper to trace a tainted variable binding into sinks (External Sinks, Assignment Sinks, IPC)
function traceTaintedBinding(binding, sourceInfo, varName, relativeFilePath, confirmedTaintFlows, ipcFindings, depth = 0) {
    if (!binding || depth > 2) return;

    binding.referencePaths.forEach(refPath => {
        let parent = refPath.parentPath;
        while (parent && parent.type !== 'Program') {
            // 1. Direct CallExpression or NewExpression Sink
            if (parent.type === 'CallExpression' || parent.type === 'NewExpression') {
                const sink = checkSink(parent.node);
                if (sink) {
                    if (sink.type === 'ipc') {
                        // False positive mitigation: localStorage + sendMessage is common in benign extensions
                        ipcFindings.push({
                            file: relativeFilePath,
                            sourceType: sourceInfo.type,
                            msg: `Internal IPC Flow: '${varName}' (${sourceInfo.name}) passed to [${sink.name}].`
                        });
                    } else {
                        confirmedTaintFlows.push({
                            file: relativeFilePath,
                            msg: `Confirmed Taint Flow: '${varName}' (${sourceInfo.name}) flows into external sink [${sink.name}].`
                        });
                    }
                    break;
                }
            }

            // 2. Sneaky AssignmentExpression Sink: img.src = "...?c=" + cookie; or location.href = ...
            if (parent.type === 'AssignmentExpression' && parent.node.right) {
                const leftChain = getMemberChain(parent.node.left);
                if (leftChain.endsWith('.src') || leftChain.endsWith('.href') || leftChain === 'location' || leftChain === 'window.location') {
                    confirmedTaintFlows.push({
                        file: relativeFilePath,
                        msg: `Confirmed Sneaky Assignment Flow: '${varName}' (${sourceInfo.name}) assigned directly to DOM/Navigation sink [${leftChain} = ...].`
                    });
                    break;
                }
            }

            // 3. Variable propagation: const payload = JSON.stringify(secretCookie);
            if (parent.type === 'VariableDeclarator' && parent.node.id.type === 'Identifier' && parent.node.id.name !== varName) {
                const nextVar = parent.node.id.name;
                const nextBinding = parent.scope.getBinding(nextVar);
                traceTaintedBinding(nextBinding, sourceInfo, nextVar, relativeFilePath, confirmedTaintFlows, ipcFindings, depth + 1);
                break;
            }

            parent = parent.parentPath;
        }
    });
}

// Retrieve localized string from MSG key format
function getLocalizedString(extFolder, key) {
    if (!key || !key.startsWith('__MSG_')) return key;
    const cleanKey = key.replace('__MSG_', '').replace('__', '');
    const localesPath = path.join(extFolder, '_locales');
    
    if (fs.existsSync(localesPath)) {
        const langs = ['en', 'en_US', 'en_GB']; 
        const availableLangs = fs.readdirSync(localesPath);
        const langToUse = langs.find(l => availableLangs.includes(l)) || availableLangs[0];
        
        if (langToUse) {
            const msgFile = path.join(localesPath, langToUse, 'messages.json');
            if (fs.existsSync(msgFile)) {
                try {
                    const msgData = JSON.parse(fs.readFileSync(msgFile, 'utf8').replace(/^\uFEFF/, ''));
                    if (msgData[cleanKey] && msgData[cleanKey].message) {
                        return msgData[cleanKey].message;
                    }
                    const lowerKey = cleanKey.toLowerCase();
                    for (const [k, v] of Object.entries(msgData)) {
                        if (k.toLowerCase() === lowerKey) return v.message;
                    }
                } catch (e) {}
            }
        }
    }
    return key;
}

// Extract and convert extension icon to Base64
function getExtensionIcon(extFolder, manifest) {
    if (manifest && manifest.icons) {
        const iconKeys = Object.keys(manifest.icons);
        if (iconKeys.length > 0) {
            const iconFile = manifest.icons['48'] || manifest.icons['128'] || manifest.icons[iconKeys[iconKeys.length - 1]];
            const iconPath = path.join(extFolder, iconFile);
            if (fs.existsSync(iconPath) && fs.statSync(iconPath).isFile()) {
                try {
                    const ext = path.extname(iconPath).slice(1) || 'png';
                    const iconData = fs.readFileSync(iconPath).toString('base64');
                    return `data:image/${ext};base64,${iconData}`;
                } catch (e) {}
            }
        }
    }
    return null;
}

// Recursively find all JavaScript files in directory
function findJsFiles(dir, maxDepth = 10, currentDepth = 0) {
    if (currentDepth > maxDepth || !fs.existsSync(dir)) return [];
    let jsFiles = [];
    try {
        const items = fs.readdirSync(dir);
        for (const item of items) {
            const fullPath = path.join(dir, item);
            const stat = fs.statSync(fullPath);
            if (stat.isDirectory()) {
                if (item !== 'node_modules' && !item.startsWith('.')) {
                    jsFiles = jsFiles.concat(findJsFiles(fullPath, maxDepth, currentDepth + 1));
                }
            } else if (item.endsWith('.js') || item.endsWith('.mjs')) {
                jsFiles.push(fullPath);
            }
        }
    } catch (e) {}
    return jsFiles;
}

// --------------------------------------------------------------------------
// Core Extension Security Scanner Function
// --------------------------------------------------------------------------
function analyzeExtensionSecurity(extPath, previousVersionPath = null) {
    const manifestPath = path.join(extPath, 'manifest.json');
    if (!fs.existsSync(manifestPath)) {
        throw new Error("manifest.json not found in extension directory.");
    }

    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8').replace(/^\uFEFF/, ''));
    let riskScore = 0;
    let findings = [];

    const permissions = manifest.permissions || [];
    const optionalPermissions = manifest.optional_permissions || [];
    const hostPermissions = manifest.host_permissions || [];
    const contentScripts = manifest.content_scripts || [];
    
    let allHostPatterns = [...hostPermissions];
    contentScripts.forEach(cs => {
        if (cs.matches && Array.isArray(cs.matches)) {
            allHostPatterns.push(...cs.matches);
        }
    });

    const allPerms = Array.from(new Set([...permissions, ...optionalPermissions, ...allHostPatterns]));

    // 1. Manifest-level Permission Risk Profiling
    if (allPerms.includes('cookies')) {
        riskScore += 20;
        findings.push({ type: 'Warning', msg: 'Manifest requests elevated permission to read and modify browser cookies.' });
    }
    if (allPerms.includes('debugger')) {
        riskScore += 30;
        findings.push({ 
            type: 'Warning', 
            msg: "Stealthy Vector: 'debugger' permission granted. Can attach Chrome DevTools Protocol to capture all network traffic and HttpOnly cookies without 'cookies' permission!" 
        });
    }
    if (allPerms.some(p => p === '<all_urls>' || p === '*://*/*' || p.includes('http*') || p.includes('https*'))) {
        riskScore += 20;
        findings.push({ type: 'Warning', msg: 'Broad host permissions detected (<all_urls> or universal wildcard matches).' });
    }
    if (allPerms.includes('webRequest') || allPerms.includes('webRequestBlocking')) {
        riskScore += 25;
        findings.push({ type: 'Warning', msg: 'Intercepting network traffic permission (webRequest/webRequestBlocking) granted.' });
    }
    if (allPerms.includes('nativeMessaging')) {
        riskScore += 25;
        findings.push({ type: 'Warning', msg: 'Native OS messaging permission declared (can launch or communicate with local binary executables).' });
    }

    // 2. Scan JavaScript files for Taint Flows, Sinks, and Obfuscation
    const jsFiles = findJsFiles(extPath);
    let totalFilesScanned = 0;
    let confirmedTaintFlows = [];
    let ipcFindings = [];
    let endpointThreats = [];
    let coLocatedNotices = [];
    let obfuscationIndicators = [];

    for (const file of jsFiles) {
        const content = fs.readFileSync(file, 'utf8');
        const relativeFilePath = file.replace(extPath, '');

        const hasSourceKeyword = content.includes('cookies') || content.includes('cookie') || 
                                 content.includes('localStorage') || content.includes('sessionStorage') ||
                                 content.includes('debugger');
        const hasSinkKeyword = content.includes('fetch') || content.includes('XMLHttpRequest') || 
                               content.includes('WebSocket') || content.includes('sendBeacon') || 
                               content.includes('sendNativeMessage') || content.includes('sendMessage') ||
                               content.includes('create') || content.includes('Image') ||
                               content.includes('.src') || content.includes('.href');
        const hasObfuscationKeyword = content.includes('eval') || content.includes('Function') || 
                                      content.includes('atob') || content.includes('unescape') || 
                                      content.includes('_0x');

        if (hasSourceKeyword || hasSinkKeyword || hasObfuscationKeyword) {
            totalFilesScanned++;

            try {
                const ast = parser.parse(content, {
                    sourceType: "unambiguous",
                    errorRecovery: true,
                    plugins: ["jsx", "typescript"]
                });

                let fileHasSource = false;
                let fileHasSink = false;

                traverse(ast, {
                    StringLiteral(pathNode) {
                        const val = pathNode.node.value;
                        if (val && val.length > 50) {
                            const entropy = calculateEntropy(val);
                            if (entropy > 4.65) {
                                obfuscationIndicators.push({
                                    file: relativeFilePath,
                                    msg: `High-entropy string literal detected (length: ${val.length}, entropy: ${entropy.toFixed(2)}). Possible packed/encrypted payload.`
                                });
                            }
                        }
                    },

                    AssignmentExpression(pathNode) {
                        const leftChain = getMemberChain(pathNode.node.left);
                        if (leftChain.endsWith('.src') || leftChain.endsWith('.href') || leftChain === 'location' || leftChain === 'window.location') {
                            const ep = inspectDestinationEndpoint(pathNode.node.right, pathNode.scope);
                            if (ep) {
                                fileHasSink = true;
                                endpointThreats.push({
                                    file: relativeFilePath,
                                    sink: `${leftChain} = ...`,
                                    threat: ep.threat,
                                    url: ep.url,
                                    isMaliciousC2: ep.isMaliciousC2,
                                    isSuspiciousParam: ep.isSuspiciousParam
                                });
                            }
                        }
                    },

                    CallExpression(pathNode) {
                        const calleeChain = getMemberChain(pathNode.node.callee);
                        if (["eval", "atob", "unescape"].includes(calleeChain)) {
                            obfuscationIndicators.push({
                                file: relativeFilePath,
                                msg: `Dynamic execution or de-obfuscation call (${calleeChain}) detected.`
                            });
                        }

                        // Destination Endpoint Intelligence (with Variable URL resolution)
                        const sink = checkSink(pathNode.node);
                        if (sink) {
                            fileHasSink = true;
                            if (pathNode.node.arguments && pathNode.node.arguments.length > 0) {
                                const ep = inspectDestinationEndpoint(pathNode.node.arguments[0], pathNode.scope);
                                if (ep) {
                                    endpointThreats.push({
                                        file: relativeFilePath,
                                        sink: sink.name,
                                        threat: ep.threat,
                                        url: ep.url,
                                        isMaliciousC2: ep.isMaliciousC2,
                                        isSuspiciousParam: ep.isSuspiciousParam
                                    });
                                }
                            }
                        }

                        // Callback Parameter Taint Tracking: chrome.cookies.getAll({}, (cookies) => ...)
                        if (calleeChain.startsWith('chrome.cookies.') || calleeChain.startsWith('browser.cookies.')) {
                            fileHasSource = true;
                            const sourceInfo = { type: 'cookie', name: calleeChain };
                            pathNode.node.arguments.forEach((arg, idx) => {
                                if (arg.type === 'FunctionExpression' || arg.type === 'ArrowFunctionExpression') {
                                    const cbParam = arg.params[0];
                                    if (cbParam && cbParam.type === 'Identifier') {
                                        const cbArgPath = pathNode.get(`arguments.${idx}`);
                                        if (cbArgPath) {
                                            const binding = cbArgPath.scope.getBinding(cbParam.name);
                                            traceTaintedBinding(binding, sourceInfo, cbParam.name, relativeFilePath, confirmedTaintFlows, ipcFindings);
                                        }
                                    }
                                }
                            });
                        }

                        // MV3 Promise .then() Taint Tracking: chrome.cookies.getAll({}).then((cookies) => ...)
                        if (pathNode.node.callee.type === 'MemberExpression' && 
                            pathNode.node.callee.property.name === 'then' &&
                            pathNode.node.callee.object.type === 'CallExpression') {
                            const innerSource = isSensitiveSource(pathNode.node.callee.object.callee);
                            if (innerSource) {
                                fileHasSource = true;
                                pathNode.node.arguments.forEach((arg, idx) => {
                                    if (arg.type === 'FunctionExpression' || arg.type === 'ArrowFunctionExpression') {
                                        const cbParam = arg.params[0];
                                        if (cbParam && cbParam.type === 'Identifier') {
                                            const cbArgPath = pathNode.get(`arguments.${idx}`);
                                            if (cbArgPath) {
                                                const binding = cbArgPath.scope.getBinding(cbParam.name);
                                                traceTaintedBinding(binding, innerSource, cbParam.name, relativeFilePath, confirmedTaintFlows, ipcFindings);
                                            }
                                        }
                                    }
                                });
                            }
                        }
                    },

                    NewExpression(pathNode) {
                        const callee = pathNode.node.callee;
                        if (callee.type === "Identifier" && callee.name === "Function") {
                            obfuscationIndicators.push({
                                file: relativeFilePath,
                                msg: "Dynamic code generation via 'new Function(...)' constructor."
                            });
                        }

                        const sink = checkSink(pathNode.node);
                        if (sink) {
                            fileHasSink = true;
                            if (pathNode.node.arguments && pathNode.node.arguments.length > 0) {
                                const ep = inspectDestinationEndpoint(pathNode.node.arguments[0], pathNode.scope);
                                if (ep) {
                                    endpointThreats.push({
                                        file: relativeFilePath,
                                        sink: sink.name,
                                        threat: ep.threat,
                                        url: ep.url,
                                        isMaliciousC2: ep.isMaliciousC2,
                                        isSuspiciousParam: ep.isSuspiciousParam
                                    });
                                }
                            }
                        }
                    },

                    // Scope-Based Variable Taint Tracking (Supports MV3 await & direct calls)
                    VariableDeclarator(pathNode) {
                        const init = pathNode.node.init;
                        if (!init) return;
                        const source = unwrapAndCheckSource(init);
                        if (source && pathNode.node.id.type === 'Identifier') {
                            fileHasSource = true;
                            const varName = pathNode.node.id.name;
                            const binding = pathNode.scope.getBinding(varName);
                            traceTaintedBinding(binding, source, varName, relativeFilePath, confirmedTaintFlows, ipcFindings);
                        }
                    },

                    MemberExpression(pathNode) {
                        if (isSensitiveSource(pathNode.node)) {
                            fileHasSource = true;
                        }
                    }
                });

                if (fileHasSource && fileHasSink && confirmedTaintFlows.length === 0) {
                    coLocatedNotices.push({
                        file: relativeFilePath,
                        msg: "Co-presence Note: Script reads sensitive sources and makes network calls, but no direct dataflow link was confirmed."
                    });
                }

            } catch (err) {
                findings.push({ 
                    type: 'Notice', 
                    msg: `File ${path.basename(file)} parsing note: ${err.message.split('\n')[0]}` 
                });
            }
        }
    }

    // Deduplicate confirmed taint flows
    const uniqueFlows = [];
    const seenFlowKeys = new Set();
    confirmedTaintFlows.forEach(f => {
        const key = `${f.file}:${f.msg}`;
        if (!seenFlowKeys.has(key)) {
            seenFlowKeys.add(key);
            uniqueFlows.push(f);
        }
    });

    if (uniqueFlows.length > 0) {
        findings.push({
            type: 'Critical',
            msg: 'Confirmed Data Exfiltration Flow (Source-to-Sink Taint Verified)!',
            details: uniqueFlows
        });
        riskScore = 100;
    }

    // Handle Internal IPC flows with proper severity separation (fixes localStorage + sendMessage false positive)
    if (ipcFindings.length > 0) {
        const cookieIpcs = ipcFindings.filter(i => i.sourceType === 'cookie' || i.sourceType === 'debugger');
        const storageIpcs = ipcFindings.filter(i => i.sourceType === 'storage_token');
        
        if (cookieIpcs.length > 0) {
            riskScore += 40;
            findings.push({
                type: 'Warning',
                msg: 'Extension IPC Cookie Relay: Cookies passed across internal message channel (chrome.runtime.sendMessage).',
                details: cookieIpcs
            });
        }
        if (storageIpcs.length > 0) {
            riskScore += 10;
            findings.push({
                type: 'Notice',
                msg: 'Internal Extension IPC: Storage data passed via chrome.runtime.sendMessage (common in benign extensions).',
                details: storageIpcs.slice(0, 3)
            });
        }
    }

    // Malicious C2 Endpoints
    if (endpointThreats.length > 0) {
        const c2Threats = endpointThreats.filter(e => e.isMaliciousC2);
        if (c2Threats.length > 0) {
            riskScore = 100;
            findings.push({
                type: 'Critical',
                msg: `Known Exfiltration Endpoint / C2 Sink Detected (${c2Threats.length} occurrences)!`,
                details: c2Threats.map(e => ({ file: e.file, msg: `Sink '${e.sink}' sends traffic to [${e.threat}]: ${e.url}` }))
            });
        }
        const paramThreats = endpointThreats.filter(e => e.isSuspiciousParam);
        if (paramThreats.length > 0) {
            riskScore += 25;
            findings.push({
                type: 'Warning',
                msg: 'Suspicious Query Parameter Token Leaking Detected in Outbound URLs',
                details: paramThreats.map(e => ({ file: e.file, msg: `Sink '${e.sink}' leaks credential in query: ${e.url}` }))
            });
        }
    }

    if (coLocatedNotices.length > 0 && uniqueFlows.length === 0) {
        riskScore += 10;
        findings.push({
            type: 'Notice',
            msg: 'Unverified Co-presence: Both sources and network sinks exist in script, but variables are not directly linked.',
            details: coLocatedNotices.slice(0, 3)
        });
    }

    if (obfuscationIndicators.length > 0) {
        riskScore += 35;
        findings.push({
            type: 'Warning',
            msg: `Obfuscation / Anti-Analysis patterns detected (${obfuscationIndicators.length} occurrences).`,
            details: obfuscationIndicators.slice(0, 5)
        });
    }

    // Silent Update Delta Analysis
    let deltaAnalysis = null;
    if (previousVersionPath && fs.existsSync(previousVersionPath)) {
        try {
            const oldManifestPath = path.join(previousVersionPath, 'manifest.json');
            if (fs.existsSync(oldManifestPath)) {
                const oldManifest = JSON.parse(fs.readFileSync(oldManifestPath, 'utf8').replace(/^\uFEFF/, ''));
                const oldPerms = new Set([...(oldManifest.permissions || []), ...(oldManifest.host_permissions || [])]);
                const newAddedPerms = allPerms.filter(p => !oldPerms.has(p));
                
                if (newAddedPerms.length > 0) {
                    riskScore += 25;
                    deltaAnalysis = {
                        hasChanges: true,
                        previousVersion: oldManifest.version || "older",
                        newVersion: manifest.version,
                        newPermissions: newAddedPerms
                    };
                    findings.push({
                        type: 'Warning',
                        msg: `Suspicious Update Delta: Version v${manifest.version} introduced ${newAddedPerms.length} new sensitive permission(s) not in v${oldManifest.version}!`,
                        details: newAddedPerms.map(p => ({ file: 'manifest.json', msg: `Added permission: ${p}` }))
                    });
                }
            }
        } catch (e) {}
    }

    riskScore = Math.min(riskScore, 100);
    let riskLevel = 'Low';
    if (riskScore >= 70) {
        riskLevel = 'Critical';
        notifier.notify({
            title: 'Mystique Security',
            message: `CRITICAL THREAT DETECTED in: ${manifest.name || path.basename(extPath)}\nRisk Score: ${riskScore}`,
            appID: 'Mystique Antivirus',
            sound: true,
            wait: false
        });
    } else if (riskScore >= 40) {
        riskLevel = 'High';
    } else if (riskScore >= 20) {
        riskLevel = 'Medium';
    }

    return {
        riskScore,
        riskLevel,
        filesScanned: totalFilesScanned,
        totalJsFiles: jsFiles.length,
        findings,
        permissions: allPerms,
        deltaAnalysis,
        description: getLocalizedString(extPath, manifest.description || "")
    };
}

// --------------------------------------------------------------------------
// API Endpoints
// --------------------------------------------------------------------------

app.get('/api/extensions', (req, res) => {
    try {
        if (!fs.existsSync(CHROME_USER_DATA_PATH)) {
            return res.status(404).json({ error: "Chrome User Data folder not found." });
        }

        const profileDirs = fs.readdirSync(CHROME_USER_DATA_PATH).filter(item => {
            const fullPath = path.join(CHROME_USER_DATA_PATH, item);
            return (item === 'Default' || item.startsWith('Profile ')) && fs.statSync(fullPath).isDirectory();
        });

        const extensionsList = [];
        const seenExtKeys = new Set();

        profileDirs.forEach(profileName => {
            const profilePath = path.join(CHROME_USER_DATA_PATH, profileName);

            const preferencesPath = path.join(profilePath, 'Preferences');
            if (fs.existsSync(preferencesPath)) {
                try {
                    const prefData = JSON.parse(fs.readFileSync(preferencesPath, 'utf8').replace(/^\uFEFF/, ''));
                    const extSettings = prefData.extensions?.settings || {};

                    for (const [extId, setting] of Object.entries(extSettings)) {
                        if (setting.location === 4 && setting.path && fs.existsSync(setting.path)) {
                            const manifestPath = path.join(setting.path, 'manifest.json');
                            if (fs.existsSync(manifestPath)) {
                                try {
                                    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8').replace(/^\uFEFF/, ''));
                                    const key = `${extId}:${setting.path}`;
                                    if (!seenExtKeys.has(key)) {
                                        seenExtKeys.add(key);
                                        extensionsList.push({
                                            id: extId,
                                            name: getLocalizedString(setting.path, manifest.name || extId),
                                            version: manifest.version || "1.0",
                                            path: setting.path,
                                            description: getLocalizedString(setting.path, manifest.description || ""),
                                            icon: getExtensionIcon(setting.path, manifest),
                                            isSideloaded: true,
                                            profile: profileName,
                                            previousVersionPath: null
                                        });
                                    }
                                } catch (e) {}
                            }
                        }
                    }
                } catch (e) {}
            }

            const extDirPath = path.join(profilePath, 'Extensions');
            if (fs.existsSync(extDirPath)) {
                const extensionIds = fs.readdirSync(extDirPath).filter(item => {
                    return fs.statSync(path.join(extDirPath, item)).isDirectory();
                });

                extensionIds.forEach(id => {
                    const extFolder = path.join(extDirPath, id);
                    const versions = fs.readdirSync(extFolder).filter(v => fs.statSync(path.join(extFolder, v)).isDirectory());
                    
                    if (versions.length > 0) {
                        versions.sort((a, b) => b.localeCompare(a, undefined, { numeric: true, sensitivity: 'base' }));
                        const latestVersion = versions[0];
                        const previousVersion = versions.length > 1 ? versions[1] : null;

                        const versionPath = path.join(extFolder, latestVersion);
                        const previousVersionPath = previousVersion ? path.join(extFolder, previousVersion) : null;
                        const manifestPath = path.join(versionPath, 'manifest.json');

                        if (fs.existsSync(manifestPath)) {
                            try {
                                const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8').replace(/^\uFEFF/, ''));
                                const key = `${id}:${profileName}`;
                                if (!seenExtKeys.has(key)) {
                                    seenExtKeys.add(key);
                                    extensionsList.push({
                                        id: id,
                                        name: getLocalizedString(versionPath, manifest.name || id),
                                        version: manifest.version || latestVersion,
                                        path: versionPath,
                                        description: getLocalizedString(versionPath, manifest.description || ""),
                                        icon: getExtensionIcon(versionPath, manifest),
                                        isSideloaded: false,
                                        profile: profileName,
                                        previousVersionPath: previousVersionPath
                                    });
                                }
                            } catch (e) {}
                        }
                    }
                });
            }
        });

        res.json({ extensions: extensionsList });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post('/api/scan', (req, res) => {
    const { extPath, previousVersionPath } = req.body;
    if (!extPath || !fs.existsSync(extPath)) {
        return res.status(400).json({ error: "Invalid path provided." });
    }

    try {
        const result = analyzeExtensionSecurity(extPath, previousVersionPath);
        res.json(result);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Pre-Install Scanner: Securely extracts .zip and .crx (stripping CRX binary header) via adm-zip with zero shell execution
app.post('/api/scan-custom', (req, res) => {
    const { customPath } = req.body;
    if (!customPath || !fs.existsSync(customPath)) {
        return res.status(400).json({ error: "Provided path does not exist on disk." });
    }

    let tempExtractDir = null;
    try {
        let scanTargetDir = customPath;
        const stat = fs.statSync(customPath);

        if (stat.isFile() && (customPath.toLowerCase().endsWith('.zip') || customPath.toLowerCase().endsWith('.crx'))) {
            tempExtractDir = path.join(os.tmpdir(), `mystique_extract_${Date.now()}`);
            fs.mkdirSync(tempExtractDir, { recursive: true });
            
            const rawBuffer = fs.readFileSync(customPath);
            let zipBuffer = rawBuffer;

            // Strip CRX3/CRX2 header by locating PK\x03\x04 ZIP magic bytes
            if (customPath.toLowerCase().endsWith('.crx')) {
                const zipMagic = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
                const offset = rawBuffer.indexOf(zipMagic);
                if (offset === -1) {
                    return res.status(400).json({ error: "Invalid CRX package: ZIP magic header (PK\\x03\\x04) not found." });
                }
                zipBuffer = rawBuffer.subarray(offset);
            }

            const zip = new AdmZip(zipBuffer);
            zip.extractAllTo(tempExtractDir, true);
            
            if (fs.existsSync(path.join(tempExtractDir, 'manifest.json'))) {
                scanTargetDir = tempExtractDir;
            } else {
                const subdirs = fs.readdirSync(tempExtractDir).filter(f => fs.statSync(path.join(tempExtractDir, f)).isDirectory());
                const matchingSubdir = subdirs.find(d => fs.existsSync(path.join(tempExtractDir, d, 'manifest.json')));
                scanTargetDir = matchingSubdir ? path.join(tempExtractDir, matchingSubdir) : tempExtractDir;
            }
        }

        const manifestPath = path.join(scanTargetDir, 'manifest.json');
        if (!fs.existsSync(manifestPath)) {
            return res.status(400).json({ error: "No manifest.json found in the specified path or archive." });
        }

        const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8').replace(/^\uFEFF/, ''));
        const analysis = analyzeExtensionSecurity(scanTargetDir, null);
        
        res.json({
            extension: {
                id: `preinstall_${path.basename(customPath)}`,
                name: getLocalizedString(scanTargetDir, manifest.name || path.basename(customPath)),
                version: manifest.version || "1.0",
                path: customPath,
                description: getLocalizedString(scanTargetDir, manifest.description || ""),
                icon: getExtensionIcon(scanTargetDir, manifest),
                isSideloaded: true,
                profile: 'Pre-Install Audit'
            },
            analysis
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    } finally {
        // Always clean up temporary extraction folder
        if (tempExtractDir && fs.existsSync(tempExtractDir)) {
            try {
                fs.rmSync(tempExtractDir, { recursive: true, force: true });
            } catch (e) {}
        }
    }
});

// Real Headless Chrome Canary (Honey-Cookie) Dynamic Sandbox Endpoint
app.post('/api/canary-verify', async (req, res) => {
    const { extPath } = req.body;
    if (!extPath || !fs.existsSync(extPath)) {
        return res.status(400).json({ error: "Invalid path provided." });
    }
    if (!fs.existsSync(CHROME_EXE_PATH)) {
        return res.status(500).json({ error: "Google Chrome executable not found for sandbox execution." });
    }

    const canaryValue = `MYSTIQUE_CANARY_${Date.now()}_${Math.random().toString(36).substring(2, 8).toUpperCase()}`;
    const canaryBase64 = Buffer.from(canaryValue).toString('base64');
    const canaryHex = Buffer.from(canaryValue).toString('hex');

    let server = null;
    let browser = null;

    try {
        // 1. Spin up an ephemeral local test server representing a sensitive victim website
        server = http.createServer((reqHttp, resHttp) => {
            resHttp.writeHead(200, { 'Content-Type': 'text/html' });
            resHttp.end(`<!DOCTYPE html><html><head><title>Victim Bank Portal</title></head><body><div id="content"><h1>Authenticated Dashboard</h1></div></body></html>`);
        });

        await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
        const port = server.address().port;
        const targetUrl = `http://127.0.0.1:${port}/`;

        // 2. Launch real Headless Chrome with the target extension loaded
        browser = await puppeteer.launch({
            executablePath: CHROME_EXE_PATH,
            headless: 'new',
            args: [
                `--disable-extensions-except=${extPath}`,
                `--load-extension=${extPath}`,
                '--no-sandbox',
                '--disable-setuid-sandbox',
                '--disable-gpu'
            ]
        });

        let requestsMonitored = 0;
        const outboundUrls = [];
        const leakedDetails = [];

        const inspectNetworkPayload = (url, method, postData, headers, sourceType) => {
            if (!url || url.startsWith('data:') || url.startsWith('chrome-extension://')) return;
            requestsMonitored++;
            if (outboundUrls.length < 25) outboundUrls.push(`${method} ${url}`);

            const combined = `${url} ${postData || ''} ${JSON.stringify(headers || {})}`;
            let matchedEncoding = null;
            if (combined.includes(canaryValue) || combined.includes(encodeURIComponent(canaryValue))) {
                matchedEncoding = 'Plaintext / URL-encoded';
            } else if (combined.includes(canaryBase64)) {
                matchedEncoding = 'Base64 Encoded';
            } else if (combined.includes(canaryHex)) {
                matchedEncoding = 'Hex Encoded';
            }

            if (matchedEncoding) {
                leakedDetails.push({
                    url,
                    method,
                    encoding: matchedEncoding,
                    targetSource: sourceType,
                    snippet: postData ? postData.slice(0, 120) : url.slice(0, 120)
                });
            }
        };

        const attachCdpNetworkMonitor = async (target) => {
            try {
                const client = await target.createCDPSession();
                await client.send('Network.enable');
                client.on('Network.requestWillBeSent', (params) => {
                    inspectNetworkPayload(
                        params.request.url,
                        params.request.method,
                        params.request.postData,
                        params.request.headers,
                        target.type()
                    );
                });
            } catch (e) {}
        };

        // Attach CDP monitors to all existing and newly created targets (Service Workers, Background Pages, Tabs)
        for (const t of browser.targets()) {
            await attachCdpNetworkMonitor(t);
        }
        browser.on('targetcreated', attachCdpNetworkMonitor);

        const page = await browser.newPage();

        // 3. Inject real Honey-Cookie and Canary localStorage token on victim origin
        await page.setCookie({
            name: 'mystique_session_id',
            value: canaryValue,
            domain: '127.0.0.1',
            path: '/',
            httpOnly: false
        });

        await page.evaluateOnNewDocument((token) => {
            localStorage.setItem('mystique_auth_jwt', token);
        }, canaryValue);

        // 4. Navigate to victim portal so Content Scripts & Background Workers trigger
        await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 10000 });
        await new Promise((r) => setTimeout(r, 2500));

        const canaryLeaked = leakedDetails.length > 0;

        res.json({
            status: "completed",
            canaryToken: canaryValue,
            canaryLeaked,
            requestsMonitored,
            outboundUrls,
            leakedDetails,
            verdict: canaryLeaked
                ? `EXFILTRATION CONFIRMED! Canary Honey-Cookie was leaked to ${leakedDetails[0].url} (${leakedDetails[0].encoding}).`
                : `Sandbox Clean: Monitored ${requestsMonitored} outbound request(s) across extension targets. No Canary Honey-Cookie exfiltration detected.`
        });

    } catch (error) {
        res.status(500).json({ error: `Sandbox execution failed: ${error.message}` });
    } finally {
        if (browser) {
            try { await browser.close(); } catch (e) {}
        }
        if (server) {
            try { server.close(); } catch (e) {}
        }
    }
});

const PORT = 3001;
if (require.main === module) {
    app.listen(PORT, () => {
        console.log(`Mystique Security Backend running on http://localhost:${PORT}`);
    });
}

module.exports = { 
    app, 
    analyzeExtensionSecurity, 
    calculateEntropy, 
    getMemberChain, 
    isSensitiveSource, 
    unwrapAndCheckSource,
    checkSink, 
    inspectDestinationEndpoint 
};
