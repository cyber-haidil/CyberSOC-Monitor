import { useState, useEffect, useRef, useCallback } from "react";
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell,
  LineChart, Line, RadarChart, Radar, PolarGrid, PolarAngleAxis,
  XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend
} from "recharts";

// ── Palette & constants ────────────────────────────────────────────────────
const C = {
  bg: "#080c14",
  surface: "#0d1421",
  card: "#111827",
  border: "#1e2d45",
  cyan: "#00d4ff",
  blue: "#0ea5e9",
  purple: "#8b5cf6",
  green: "#10b981",
  yellow: "#f59e0b",
  orange: "#f97316",
  red: "#ef4444",
  text: "#e2e8f0",
  muted: "#64748b",
  dim: "#334155",
};

const SEV = {
  Critical: { color: C.red, bg: "rgba(239,68,68,0.12)", label: "CRITICAL" },
  High: { color: C.orange, bg: "rgba(249,115,22,0.12)", label: "HIGH" },
  Medium: { color: C.yellow, bg: "rgba(245,158,11,0.12)", label: "MEDIUM" },
  Low: { color: C.green, bg: "rgba(16,185,129,0.12)", label: "LOW" },
  Info: { color: C.blue, bg: "rgba(14,165,233,0.12)", label: "INFO" },
};

// MITRE ATT&CK tactic names (framework reference data, not simulated events)
const MITRE_TACTIC_NAMES = ["Initial Access","Execution","Persistence","Privilege Escalation","Defense Evasion","Credential Access","Discovery","Lateral Movement","Collection","Command and Control","Exfiltration","Impact"];

// ── Empty-state helper ─────────────────────────────────────────────────────
// This dashboard ships with no mock/simulated data. Every list, chart, and
// stat below is derived from the `logs` / `alerts` state, which starts empty
// and is meant to be populated by wiring up a real SIEM/EDR data source
// (e.g. via the Settings → Integrations page or a backend feed).
function EmptyState({ icon = "🗂️", title, subtitle }) {
  return (
    <div style={{
      display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center",
      padding: "40px 20px", textAlign: "center", color: C.muted,
    }}>
      <div style={{ fontSize: 28, marginBottom: 8, opacity: 0.6 }}>{icon}</div>
      <div style={{ color: C.text, fontSize: 13, fontWeight: 600 }}>{title}</div>
      {subtitle && <div style={{ fontSize: 12, marginTop: 4, maxWidth: 360 }}>{subtitle}</div>}
    </div>
  );
}

// ── Sub-components ─────────────────────────────────────────────────────────
function GlowBadge({ sev }) {
  const s = SEV[sev] || SEV.Info;
  return (
    <span style={{
      background: s.bg, color: s.color, border: `1px solid ${s.color}40`,
      borderRadius: 4, padding: "2px 8px", fontSize: 11, fontWeight: 700,
      fontFamily: "monospace", letterSpacing: 1,
    }}>{s.label}</span>
  );
}

function StatCard({ label, value, icon, color, delta }) {
  return (
    <div style={{
      background: C.card, border: `1px solid ${C.border}`,
      borderRadius: 12, padding: "18px 20px", position: "relative", overflow: "hidden",
    }}>
      <div style={{
        position: "absolute", top: 0, left: 0, right: 0, height: 2,
        background: `linear-gradient(90deg, ${color}, transparent)`,
      }} />
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
        <div>
          <div style={{ color: C.muted, fontSize: 11, fontWeight: 600, letterSpacing: 1, marginBottom: 6 }}>{label.toUpperCase()}</div>
          <div style={{ color: C.text, fontSize: 28, fontWeight: 800, lineHeight: 1 }}>{value.toLocaleString()}</div>
          {delta !== undefined && (
            <div style={{ color: delta >= 0 ? C.red : C.green, fontSize: 11, marginTop: 4 }}>
              {delta >= 0 ? "▲" : "▼"} {Math.abs(delta)}% vs yesterday
            </div>
          )}
        </div>
        <div style={{
          width: 40, height: 40, borderRadius: 10,
          background: `${color}20`, display: "flex", alignItems: "center",
          justifyContent: "center", fontSize: 18,
        }}>{icon}</div>
      </div>
    </div>
  );
}

function SectionHeader({ title, subtitle, action }) {
  return (
    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
      <div>
        <h2 style={{ color: C.text, fontSize: 16, fontWeight: 700, margin: 0 }}>{title}</h2>
        {subtitle && <div style={{ color: C.muted, fontSize: 12, marginTop: 2 }}>{subtitle}</div>}
      </div>
      {action}
    </div>
  );
}

function Btn({ children, onClick, variant = "ghost", style = {} }) {
  const styles = {
    primary: { background: `linear-gradient(135deg, ${C.cyan}, ${C.blue})`, color: "#000", border: "none" },
    danger: { background: C.red + "20", color: C.red, border: `1px solid ${C.red}40` },
    ghost: { background: "transparent", color: C.muted, border: `1px solid ${C.border}` },
    active: { background: C.cyan + "15", color: C.cyan, border: `1px solid ${C.cyan}40` },
  };
  return (
    <button onClick={onClick} style={{
      ...styles[variant], borderRadius: 8, padding: "6px 14px",
      fontSize: 12, fontWeight: 600, cursor: "pointer", display: "flex",
      alignItems: "center", gap: 6, transition: "all 0.2s", ...style,
    }}>{children}</button>
  );
}

function LiveDot({ active }) {
  return (
    <span style={{ position: "relative", display: "inline-flex", alignItems: "center", gap: 6 }}>
      <span style={{
        width: 8, height: 8, borderRadius: "50%",
        background: active ? C.green : C.muted,
        boxShadow: active ? `0 0 8px ${C.green}` : "none",
        animation: active ? "pulse 2s infinite" : "none",
      }} />
      <style>{`@keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}`}</style>
    </span>
  );
}

// ── Page: Dashboard ────────────────────────────────────────────────────────
function Dashboard({ logs, alerts }) {
  // All figures below are derived live from `logs` / `alerts`. With no
  // connected data source both arrays are empty, so everything reads 0
  // until real events start flowing in.
  const countBy = (arr, key, val) => arr.filter(x => x[key] === val).length;

  const timeline = Array.from({ length: 24 }, (_, i) => {
    const hourLabel = `${String(i).padStart(2, "0")}:00`;
    const hourLogs = logs.filter(l => new Date(l.ts).getHours() === i);
    return {
      hour: hourLabel,
      critical: countBy(hourLogs, "severity", "Critical"),
      high: countBy(hourLogs, "severity", "High"),
      medium: countBy(hourLogs, "severity", "Medium"),
      low: countBy(hourLogs, "severity", "Low"),
    };
  });

  const ipCounts = {};
  logs.forEach(l => { if (l.srcIP) ipCounts[l.srcIP] = (ipCounts[l.srcIP] || 0) + 1; });
  const topSrcIPs = Object.entries(ipCounts).map(([ip, count]) => ({ ip, count }))
    .sort((a, b) => b.count - a.count).slice(0, 6);

  const sevPie = [
    { name: "Critical", value: countBy(logs, "severity", "Critical"), color: C.red },
    { name: "High", value: countBy(logs, "severity", "High"), color: C.orange },
    { name: "Medium", value: countBy(logs, "severity", "Medium"), color: C.yellow },
    { name: "Low", value: countBy(logs, "severity", "Low"), color: C.green },
    { name: "Info", value: countBy(logs, "severity", "Info"), color: C.blue },
  ];

  const mitreHeat = MITRE_TACTIC_NAMES.map((t) => ({
    tactic: t.replace(" ", "_"),
    value: countBy(alerts, "tactic", t),
  }));

  const stats = [
    { label: "Total Events", value: logs.length, icon: "📊", color: C.blue },
    { label: "Critical Alerts", value: countBy(alerts, "severity", "Critical"), icon: "🔴", color: C.red },
    { label: "High Alerts", value: countBy(alerts, "severity", "High"), icon: "🟠", color: C.orange },
    { label: "Medium Alerts", value: countBy(alerts, "severity", "Medium"), icon: "🟡", color: C.yellow },
    { label: "Active Incidents", value: alerts.filter(a => a.status !== "Closed").length, icon: "⚡", color: C.purple },
    { label: "Failed Logins", value: countBy(logs, "status", "Blocked"), icon: "🔐", color: C.red },
    { label: "Malware Detected", value: logs.filter(l => (l.rule || "").toLowerCase().includes("malware")).length, icon: "🦠", color: C.orange },
    { label: "Network Conns", value: logs.length, icon: "🌐", color: C.cyan },
    { label: "Threat Intel Hits", value: alerts.filter(a => a.ioc).length, icon: "🎯", color: C.purple },
    { label: "Endpoints Online", value: new Set(logs.map(l => l.host)).size, icon: "💻", color: C.green },
    { label: "Ransomware Alerts", value: alerts.filter(a => (a.rule || "").toLowerCase().includes("ransomware")).length, icon: "🔒", color: C.red },
    { label: "Suspicious Procs", value: new Set(logs.map(l => l.process)).size, icon: "⚙️", color: C.yellow },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 24 }}>
      {/* Stat grid */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill,minmax(200px,1fr))", gap: 12 }}>
        {stats.map((s) => <StatCard key={s.label} {...s} />)}
      </div>

      {/* Row 1: Timeline + Severity Pie */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 340px", gap: 16 }}>
        <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: 12, padding: 20 }}>
          <SectionHeader title="Event Timeline" subtitle="Last 24 hours by severity" />
          <ResponsiveContainer width="100%" height={220}>
            <AreaChart data={timeline}>
              <defs>
                {[["crit",C.red],["high",C.orange],["med",C.yellow],["low",C.green]].map(([id,c])=>(
                  <linearGradient key={id} id={id} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={c} stopOpacity={0.3}/>
                    <stop offset="95%" stopColor={c} stopOpacity={0}/>
                  </linearGradient>
                ))}
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke={C.border} />
              <XAxis dataKey="hour" tick={{ fill: C.muted, fontSize: 10 }} />
              <YAxis tick={{ fill: C.muted, fontSize: 10 }} />
              <Tooltip contentStyle={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius: 8 }} />
              <Area type="monotone" dataKey="critical" stroke={C.red} fill="url(#crit)" strokeWidth={2} />
              <Area type="monotone" dataKey="high" stroke={C.orange} fill="url(#high)" strokeWidth={2} />
              <Area type="monotone" dataKey="medium" stroke={C.yellow} fill="url(#med)" strokeWidth={2} />
              <Area type="monotone" dataKey="low" stroke={C.green} fill="url(#low)" strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
        <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: 12, padding: 20 }}>
          <SectionHeader title="Severity Distribution" />
          <ResponsiveContainer width="100%" height={160}>
            <PieChart>
              <Pie data={sevPie} cx="50%" cy="50%" innerRadius={45} outerRadius={70} dataKey="value" paddingAngle={3}>
                {sevPie.map((e,i)=><Cell key={i} fill={e.color} />)}
              </Pie>
              <Tooltip contentStyle={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius: 8 }} />
            </PieChart>
          </ResponsiveContainer>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, justifyContent: "center" }}>
            {sevPie.map((e)=>(
              <div key={e.name} style={{ display: "flex", alignItems: "center", gap: 4, fontSize: 11, color: C.muted }}>
                <span style={{ width: 8, height: 8, borderRadius: 2, background: e.color, display: "inline-block" }} />
                {e.name}: <b style={{ color: C.text }}>{e.value}</b>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Row 2: Top Source IPs + MITRE Heatmap */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
        <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: 12, padding: 20 }}>
          <SectionHeader title="Top Source IPs" subtitle="By event count" />
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={topSrcIPs} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" stroke={C.border} horizontal={false}/>
              <XAxis type="number" tick={{ fill: C.muted, fontSize: 10 }}/>
              <YAxis type="category" dataKey="ip" width={130} tick={{ fill: C.text, fontSize: 10, fontFamily:"monospace" }}/>
              <Tooltip contentStyle={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius:8 }}/>
              <Bar dataKey="count" radius={[0,4,4,0]}>
                {topSrcIPs.map((e,i)=><Cell key={i} fill={[C.red,C.orange,C.yellow,C.green,C.blue,C.purple][i%6]}/>)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
        <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: 12, padding: 20 }}>
          <SectionHeader title="MITRE ATT&CK Coverage" subtitle="Active techniques by tactic" />
          <ResponsiveContainer width="100%" height={200}>
            <RadarChart data={mitreHeat.slice(0,8)}>
              <PolarGrid stroke={C.border}/>
              <PolarAngleAxis dataKey="tactic" tick={{ fill: C.muted, fontSize: 9 }}/>
              <Radar dataKey="value" stroke={C.cyan} fill={C.cyan} fillOpacity={0.2} strokeWidth={2}/>
              <Tooltip contentStyle={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius:8 }}/>
            </RadarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Recent Alerts */}
      <div style={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: 12, padding: 20 }}>
        <SectionHeader title="Recent Alerts" subtitle="Latest security events" />
        <div style={{ overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
            <thead>
              <tr>{["ID","Severity","Rule","Source IP","Host","User","MITRE","Status","Time"].map(h=>(
                <th key={h} style={{ padding: "8px 12px", textAlign:"left", color: C.muted, fontWeight:600, borderBottom:`1px solid ${C.border}`, whiteSpace:"nowrap", fontSize:11, letterSpacing:0.5 }}>{h.toUpperCase()}</th>
              ))}</tr>
            </thead>
            <tbody>
              {alerts.slice(0,10).map((a)=>(
                <tr key={a.id} style={{ borderBottom:`1px solid ${C.border}20` }}>
                  <td style={{ padding:"8px 12px", color: C.cyan, fontFamily:"monospace", whiteSpace:"nowrap" }}>{a.id}</td>
                  <td style={{ padding:"8px 12px" }}><GlowBadge sev={a.severity}/></td>
                  <td style={{ padding:"8px 12px", color: C.text, whiteSpace:"nowrap" }}>{a.rule}</td>
                  <td style={{ padding:"8px 12px", color: C.orange, fontFamily:"monospace" }}>{a.srcIP}</td>
                  <td style={{ padding:"8px 12px", color: C.text, fontFamily:"monospace" }}>{a.host}</td>
                  <td style={{ padding:"8px 12px", color: C.text }}>{a.user}</td>
                  <td style={{ padding:"8px 12px", color: C.purple, fontFamily:"monospace" }}>{a.mitre}</td>
                  <td style={{ padding:"8px 12px" }}>
                    <span style={{ color: a.status==="New"?C.red:a.status==="Closed"?C.green:C.yellow, fontSize:11, fontWeight:700 }}>
                      {a.status}
                    </span>
                  </td>
                  <td style={{ padding:"8px 12px", color: C.muted, whiteSpace:"nowrap", fontFamily:"monospace", fontSize:11 }}>
                    {new Date(a.ts).toLocaleTimeString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {alerts.length === 0 && (
            <EmptyState icon="🚨" title="No alerts yet" subtitle="Alerts will appear here once a data source is connected." />
          )}
        </div>
      </div>
    </div>
  );
}

// ── Page: Live Log Stream ──────────────────────────────────────────────────
function LiveLogs({ logs }) {
  const [paused, setPaused] = useState(false);
  const [filter, setFilter] = useState("");
  const [sevFilter, setSevFilter] = useState("All");
  const [search, setSearch] = useState("");
  const bottomRef = useRef(null);

  const visible = logs
    .filter(l => sevFilter === "All" || l.severity === sevFilter)
    .filter(l => !search || JSON.stringify(l).toLowerCase().includes(search.toLowerCase()))
    .slice(-200);

  useEffect(() => {
    if (!paused && bottomRef.current) {
      bottomRef.current.scrollIntoView({ behavior: "smooth" });
    }
  }, [logs, paused]);

  const COLS = ["Timestamp","Source IP","Dest IP","User","Host","Process","Event ID","Severity","Status","MITRE","Rule","Source"];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {/* Controls */}
      <div style={{ background: C.card, border:`1px solid ${C.border}`, borderRadius:12, padding:16, display:"flex", gap:12, flexWrap:"wrap", alignItems:"center" }}>
        <LiveDot active={!paused}/>
        <span style={{ color: C.muted, fontSize: 12 }}>{paused ? "PAUSED" : "LIVE"}</span>
        <span style={{ color: C.cyan, fontSize: 12, fontWeight:700 }}>{logs.length.toLocaleString()} events</span>
        <Btn onClick={()=>setPaused(!paused)} variant={paused?"active":"ghost"}>
          {paused ? "▶ Resume" : "⏸ Pause"}
        </Btn>
        <input
          value={search} onChange={e=>setSearch(e.target.value)}
          placeholder="Search logs…"
          style={{ background: C.surface, border:`1px solid ${C.border}`, color: C.text, borderRadius:8, padding:"6px 12px", fontSize:12, flex:1, minWidth:160, outline:"none" }}
        />
        <select
          value={sevFilter} onChange={e=>setSevFilter(e.target.value)}
          style={{ background: C.surface, border:`1px solid ${C.border}`, color: C.text, borderRadius:8, padding:"6px 10px", fontSize:12, cursor:"pointer" }}
        >
          {["All","Critical","High","Medium","Low","Info"].map(s=><option key={s}>{s}</option>)}
        </select>
      </div>

      {/* Table */}
      <div style={{ background: C.card, border:`1px solid ${C.border}`, borderRadius:12, overflow:"hidden" }}>
        <div style={{ overflowX:"auto", maxHeight:500, overflowY:"auto" }}>
          <table style={{ width:"100%", borderCollapse:"collapse", fontSize:11 }}>
            <thead style={{ position:"sticky", top:0, background: C.surface, zIndex:10 }}>
              <tr>{COLS.map(h=>(
                <th key={h} style={{ padding:"10px 10px", textAlign:"left", color: C.muted, fontWeight:600, borderBottom:`1px solid ${C.border}`, whiteSpace:"nowrap", letterSpacing:0.5 }}>{h.toUpperCase()}</th>
              ))}</tr>
            </thead>
            <tbody>
              {visible.map((l,i)=>(
                <tr key={l.id} style={{ borderBottom:`1px solid ${C.border}15`, background: i%2===0?"transparent":C.surface+"30",
                  animation: i===visible.length-1 && !paused ? "fadeIn 0.3s ease" : "none" }}>
                  <td style={{ padding:"6px 10px", color:C.muted, fontFamily:"monospace", whiteSpace:"nowrap" }}>{new Date(l.ts).toLocaleTimeString()}</td>
                  <td style={{ padding:"6px 10px", color:C.orange, fontFamily:"monospace" }}>{l.srcIP}</td>
                  <td style={{ padding:"6px 10px", color:C.blue, fontFamily:"monospace" }}>{l.dstIP}</td>
                  <td style={{ padding:"6px 10px", color:C.text }}>{l.user}</td>
                  <td style={{ padding:"6px 10px", color:C.text, fontFamily:"monospace" }}>{l.host}</td>
                  <td style={{ padding:"6px 10px", color:C.yellow, fontFamily:"monospace" }}>{l.process}</td>
                  <td style={{ padding:"6px 10px", color:C.purple, fontFamily:"monospace" }}>{l.eventId}</td>
                  <td style={{ padding:"6px 10px" }}><GlowBadge sev={l.severity}/></td>
                  <td style={{ padding:"6px 10px", color:l.status==="Blocked"?C.red:l.status==="Allowed"?C.green:C.yellow }}>{l.status}</td>
                  <td style={{ padding:"6px 10px", color:C.purple, fontFamily:"monospace" }}>{l.mitre}</td>
                  <td style={{ padding:"6px 10px", color:C.text, whiteSpace:"nowrap" }}>{l.rule}</td>
                  <td style={{ padding:"6px 10px", color:C.muted, whiteSpace:"nowrap" }}>{l.source}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {visible.length === 0 && (
            <EmptyState icon="📡" title="No log events yet" subtitle="Connect a log source (SIEM, EDR, firewall, etc.) to start streaming events here." />
          )}
          <div ref={bottomRef}/>
        </div>
        <style>{`@keyframes fadeIn{from{background:${C.cyan}10}to{background:transparent}}`}</style>
      </div>
    </div>
  );
}

// ── Page: Alerts / Incidents ───────────────────────────────────────────────
function Alerts({ alerts, onSelect }) {
  const [statusFilter, setStatusFilter] = useState("All");
  const [sevFilter, setSevFilter] = useState("All");
  const [search, setSearch] = useState("");

  const visible = alerts
    .filter(a=>statusFilter==="All"||a.status===statusFilter)
    .filter(a=>sevFilter==="All"||a.severity===sevFilter)
    .filter(a=>!search||JSON.stringify(a).toLowerCase().includes(search.toLowerCase()));

  const counts = { Critical:0, High:0, Medium:0, Low:0 };
  alerts.forEach(a => { if(counts[a.severity]!==undefined) counts[a.severity]++ });

  return (
    <div style={{ display:"flex", flexDirection:"column", gap:16 }}>
      {/* Summary bar */}
      <div style={{ display:"grid", gridTemplateColumns:"repeat(4,1fr)", gap:12 }}>
        {Object.entries(counts).map(([sev,cnt])=>(
          <div key={sev} onClick={()=>setSevFilter(sev===sevFilter?"All":sev)} style={{
            background: C.card, border:`1px solid ${SEV[sev].color}40`, borderRadius:12, padding:16,
            cursor:"pointer", transition:"all 0.2s",
            boxShadow: sevFilter===sev ? `0 0 12px ${SEV[sev].color}40` : "none",
          }}>
            <div style={{ color:SEV[sev].color, fontSize:24, fontWeight:800 }}>{cnt}</div>
            <div style={{ color:C.muted, fontSize:11, fontWeight:600, marginTop:2 }}>{sev.toUpperCase()} ALERTS</div>
          </div>
        ))}
      </div>

      {/* Filters */}
      <div style={{ display:"flex", gap:10, flexWrap:"wrap", alignItems:"center" }}>
        <input value={search} onChange={e=>setSearch(e.target.value)} placeholder="Search alerts…"
          style={{ background:C.card, border:`1px solid ${C.border}`, color:C.text, borderRadius:8, padding:"7px 12px", fontSize:12, flex:1, minWidth:180, outline:"none" }}/>
        <select value={statusFilter} onChange={e=>setStatusFilter(e.target.value)}
          style={{ background:C.card, border:`1px solid ${C.border}`, color:C.text, borderRadius:8, padding:"7px 10px", fontSize:12, cursor:"pointer" }}>
          {["All","New","Assigned","Investigating","Contained","Closed"].map(s=><option key={s}>{s}</option>)}
        </select>
      </div>

      {/* Alert cards */}
      <div style={{ display:"flex", flexDirection:"column", gap:8 }}>
        {visible.length === 0 && (
          <EmptyState icon="🚨" title="No alerts" subtitle="No alerts have been received yet, or none match the current filters." />
        )}
        {visible.slice(0,30).map(a=>(
          <div key={a.id} onClick={()=>onSelect(a)} style={{
            background:C.card, border:`1px solid ${C.border}`, borderRadius:10, padding:"14px 16px",
            cursor:"pointer", display:"flex", alignItems:"center", gap:16, flexWrap:"wrap",
            borderLeft:`3px solid ${SEV[a.severity]?.color||C.muted}`,
            transition:"all 0.2s",
          }}>
            <div style={{ fontFamily:"monospace", color:C.cyan, fontSize:12, minWidth:100 }}>{a.id}</div>
            <GlowBadge sev={a.severity}/>
            <div style={{ flex:1, color:C.text, fontSize:13, fontWeight:600 }}>{a.rule}</div>
            <div style={{ color:C.orange, fontFamily:"monospace", fontSize:12 }}>{a.srcIP}</div>
            <div style={{ color:C.muted, fontSize:11, fontFamily:"monospace" }}>{a.host}</div>
            <div style={{ color:C.purple, fontFamily:"monospace", fontSize:11 }}>{a.mitre}</div>
            <div style={{ color:a.status==="New"?C.red:a.status==="Closed"?C.green:C.yellow, fontSize:11, fontWeight:700, minWidth:80 }}>{a.status}</div>
            <div style={{ color:C.muted, fontSize:11, fontFamily:"monospace" }}>{new Date(a.ts).toLocaleString()}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Page: Incident Detail ──────────────────────────────────────────────────
function IncidentDetail({ alert, onClose, onAIInvestigate }) {
  const [aiResult, setAiResult] = useState("");
  const [aiLoading, setAiLoading] = useState(false);
  const [notes, setNotes] = useState("");
  const [status, setStatus] = useState(alert.status);

  const handleAI = async () => {
    setAiLoading(true);
    setAiResult("");
    try {
      const resp = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model: "claude-sonnet-4-6",
          max_tokens: 1000,
          system: "You are an expert SOC analyst and incident responder. Provide concise, actionable security analysis in structured format.",
          messages: [{
            role: "user",
            content: `Analyze this security incident and provide investigation steps, likely attack scenario, and recommended containment/remediation:

Incident ID: ${alert.id}
Rule Triggered: ${alert.rule}
Severity: ${alert.severity}
Source IP: ${alert.srcIP}
Affected Host: ${alert.host}
User: ${alert.user}
MITRE Technique: ${alert.mitre} (${alert.tactic})
IOC: ${alert.ioc}
Status: ${alert.status}

Provide:
1. Attack scenario analysis
2. Immediate containment steps
3. Investigation checklist
4. Eradication steps
5. Recovery recommendations
6. Lessons learned`
          }]
        })
      });
      const data = await resp.json();
      setAiResult(data.content?.[0]?.text || "No response");
    } catch(e) {
      setAiResult("AI analysis unavailable. Check API connectivity.");
    }
    setAiLoading(false);
  };

  return (
    <div style={{ position:"fixed", inset:0, background:"rgba(0,0,0,0.8)", zIndex:1000, display:"flex", alignItems:"center", justifyContent:"center", padding:24 }}>
      <div style={{ background:C.surface, border:`1px solid ${C.border}`, borderRadius:16, width:"100%", maxWidth:900, maxHeight:"90vh", overflow:"auto" }}>
        {/* Header */}
        <div style={{ padding:"20px 24px", borderBottom:`1px solid ${C.border}`, display:"flex", justifyContent:"space-between", alignItems:"center" }}>
          <div>
            <div style={{ color:C.cyan, fontFamily:"monospace", fontSize:13, marginBottom:4 }}>{alert.id}</div>
            <div style={{ color:C.text, fontSize:18, fontWeight:700 }}>{alert.rule}</div>
          </div>
          <div style={{ display:"flex", gap:10, alignItems:"center" }}>
            <GlowBadge sev={alert.severity}/>
            <select value={status} onChange={e=>setStatus(e.target.value)}
              style={{ background:C.card, border:`1px solid ${C.border}`, color:C.text, borderRadius:8, padding:"6px 10px", fontSize:12 }}>
              {["New","Assigned","Investigating","Contained","Closed"].map(s=><option key={s}>{s}</option>)}
            </select>
            <Btn onClick={onClose} variant="ghost">✕ Close</Btn>
          </div>
        </div>

        <div style={{ padding:24, display:"grid", gridTemplateColumns:"1fr 1fr", gap:20 }}>
          {/* Details */}
          <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:12, padding:16 }}>
            <div style={{ color:C.text, fontWeight:700, marginBottom:12 }}>Incident Details</div>
            {[
              ["Source IP", alert.srcIP, C.orange],
              ["Affected Host", alert.host, C.text],
              ["User", alert.user, C.text],
              ["MITRE Technique", alert.mitre, C.purple],
              ["Tactic", alert.tactic, C.cyan],
              ["IOC", alert.ioc, C.yellow],
              ["Detected", new Date(alert.ts).toLocaleString(), C.muted],
            ].map(([k,v,c])=>(
              <div key={k} style={{ display:"flex", justifyContent:"space-between", padding:"6px 0", borderBottom:`1px solid ${C.border}20`, fontSize:12 }}>
                <span style={{ color:C.muted }}>{k}</span>
                <span style={{ color:c, fontFamily:"monospace" }}>{v}</span>
              </div>
            ))}
          </div>

          {/* MITRE mapping */}
          <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:12, padding:16 }}>
            <div style={{ color:C.text, fontWeight:700, marginBottom:12 }}>MITRE ATT&CK Mapping</div>
            <div style={{ background:`${C.purple}15`, border:`1px solid ${C.purple}40`, borderRadius:8, padding:16, marginBottom:10 }}>
              <div style={{ color:C.purple, fontWeight:700, fontSize:18, fontFamily:"monospace" }}>{alert.mitre}</div>
              <div style={{ color:C.text, fontSize:13, marginTop:4 }}>{alert.tactic}</div>
            </div>
            <div style={{ color:C.muted, fontSize:11, lineHeight:1.6 }}>
              This technique maps to the <b style={{ color:C.text }}>{alert.tactic}</b> tactic in the MITRE ATT&CK framework. 
              Review the full technique details at attack.mitre.org/{alert.mitre}.
            </div>
            <div style={{ marginTop:12 }}>
              <div style={{ color:C.text, fontWeight:600, fontSize:12, marginBottom:8 }}>Recommended Actions:</div>
              {["Isolate affected endpoint","Capture memory dump","Review process tree","Block source IP","Reset credentials"].map(a=>(
                <div key={a} style={{ display:"flex", alignItems:"center", gap:8, color:C.muted, fontSize:11, marginBottom:4 }}>
                  <span style={{ color:C.cyan }}>→</span>{a}
                </div>
              ))}
            </div>
          </div>

          {/* AI Investigation */}
          <div style={{ gridColumn:"1/-1", background:C.card, border:`1px solid ${C.cyan}30`, borderRadius:12, padding:16 }}>
            <div style={{ display:"flex", justifyContent:"space-between", alignItems:"center", marginBottom:12 }}>
              <div style={{ color:C.text, fontWeight:700 }}>🤖 AI Investigation Assistant</div>
              <Btn onClick={handleAI} variant="primary" style={{ opacity: aiLoading ? 0.6 : 1 }}>
                {aiLoading ? "⟳ Analyzing…" : "Run AI Analysis"}
              </Btn>
            </div>
            {aiLoading && (
              <div style={{ color:C.cyan, fontSize:12, fontFamily:"monospace", padding:12, animation:"pulse 1s infinite" }}>
                Analyzing incident with Claude AI…
              </div>
            )}
            {aiResult && (
              <div style={{ background:C.surface, borderRadius:8, padding:16, fontSize:12, color:C.text, lineHeight:1.7, whiteSpace:"pre-wrap", maxHeight:320, overflowY:"auto" }}>
                {aiResult}
              </div>
            )}
            {!aiResult && !aiLoading && (
              <div style={{ color:C.muted, fontSize:12 }}>Click "Run AI Analysis" to get an AI-powered investigation of this incident.</div>
            )}
          </div>

          {/* Analyst notes */}
          <div style={{ gridColumn:"1/-1", background:C.card, border:`1px solid ${C.border}`, borderRadius:12, padding:16 }}>
            <div style={{ color:C.text, fontWeight:700, marginBottom:10 }}>Analyst Notes</div>
            <textarea value={notes} onChange={e=>setNotes(e.target.value)}
              placeholder="Add investigation notes, IOCs, findings…"
              style={{ width:"100%", background:C.surface, border:`1px solid ${C.border}`, color:C.text, borderRadius:8, padding:12, fontSize:12, resize:"vertical", minHeight:100, outline:"none", boxSizing:"border-box" }}/>
            <div style={{ display:"flex", justifyContent:"flex-end", marginTop:8 }}>
              <Btn variant="primary">💾 Save Notes</Btn>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

// ── Page: Threat Hunting ───────────────────────────────────────────────────
function ThreatHunting({ logs }) {
  const [query, setQuery] = useState("");
  const [queryType, setQueryType] = useState("KQL");
  const [results, setResults] = useState([]);
  const [aiQuery, setAiQuery] = useState("");
  const [aiLoading, setAiLoading] = useState(false);
  const [savedHunts, setSavedHunts] = useState([]);

  const runQuery = () => {
    const terms = query.toLowerCase().split(" ").filter(Boolean);
    const res = logs.filter(l =>
      terms.some(t => JSON.stringify(l).toLowerCase().includes(t.replace(/[^a-z0-9.]/g,"")))
    ).slice(0, 50);
    setResults(res);
  };

  const generateAIQuery = async () => {
    if (!aiQuery) return;
    setAiLoading(true);
    try {
      const resp = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model: "claude-sonnet-4-6",
          max_tokens: 1000,
          system: "You are a threat hunting expert. Generate KQL/Sigma/Lucene queries for threat hunting. Return only the query and a brief explanation.",
          messages: [{ role: "user", content: `Generate a ${queryType} query to hunt for: ${aiQuery}` }]
        })
      });
      const data = await resp.json();
      setQuery(data.content?.[0]?.text?.slice(0,300) || "");
    } catch(e) {}
    setAiLoading(false);
  };

  return (
    <div style={{ display:"flex", flexDirection:"column", gap:16 }}>
      {/* AI Query Builder */}
      <div style={{ background:C.card, border:`1px solid ${C.cyan}30`, borderRadius:12, padding:20 }}>
        <div style={{ color:C.text, fontWeight:700, marginBottom:12 }}>🤖 AI-Powered Query Builder</div>
        <div style={{ display:"flex", gap:10 }}>
          <input value={aiQuery} onChange={e=>setAiQuery(e.target.value)}
            placeholder="Describe what you want to hunt for…"
            style={{ flex:1, background:C.surface, border:`1px solid ${C.border}`, color:C.text, borderRadius:8, padding:"8px 12px", fontSize:13, outline:"none" }}/>
          <select value={queryType} onChange={e=>setQueryType(e.target.value)}
            style={{ background:C.surface, border:`1px solid ${C.border}`, color:C.text, borderRadius:8, padding:"8px 10px", fontSize:12 }}>
            {["KQL","Lucene","Sigma","Regex"].map(t=><option key={t}>{t}</option>)}
          </select>
          <Btn onClick={generateAIQuery} variant="primary" style={{ opacity:aiLoading?.6:1 }}>
            {aiLoading ? "⟳ Generating…" : "✨ Generate Query"}
          </Btn>
        </div>
      </div>

      {/* Query editor */}
      <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:12, padding:20 }}>
        <div style={{ display:"flex", justifyContent:"space-between", alignItems:"center", marginBottom:12 }}>
          <div style={{ color:C.text, fontWeight:700 }}>Query Editor — {queryType}</div>
          <div style={{ display:"flex", gap:8 }}>
            <Btn onClick={runQuery} variant="primary">▶ Run Hunt</Btn>
            <Btn onClick={()=>{
              if (!query) return;
              setSavedHunts(prev => [...prev, { name: query.slice(0,40), query, hits: results.length }]);
            }} variant="ghost">💾 Save Hunt</Btn>
            <Btn onClick={()=>{setQuery("");setResults([])}} variant="ghost">Clear</Btn>
          </div>
        </div>
        <textarea value={query} onChange={e=>setQuery(e.target.value)}
          placeholder={`Enter ${queryType} query…\ne.g. severity:Critical AND process:powershell.exe`}
          style={{ width:"100%", background:C.surface, border:`1px solid ${C.border}`, color:C.cyan, borderRadius:8, padding:12, fontSize:13, fontFamily:"monospace", resize:"vertical", minHeight:100, outline:"none", boxSizing:"border-box" }}/>
      </div>

      {/* Saved hunts */}
      {savedHunts.length === 0 && (
        <EmptyState icon="🔍" title="No saved hunts yet" subtitle="Run a query and click Save Hunt to keep it here for reuse." />
      )}
      <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fill,minmax(220px,1fr))", gap:10 }}>
        {savedHunts.map(h=>(
          <div key={h.name} onClick={()=>setQuery(h.query)} style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:10, padding:14, cursor:"pointer" }}>
            <div style={{ color:C.text, fontWeight:600, fontSize:13, marginBottom:6 }}>{h.name}</div>
            <div style={{ color:C.muted, fontFamily:"monospace", fontSize:11, marginBottom:8 }}>{h.query}</div>
            <div style={{ color:C.cyan, fontSize:11 }}>{h.hits} hits in last 24h</div>
          </div>
        ))}
      </div>

      {/* Results */}
      {results.length > 0 && (
        <div style={{ background:C.card, border:`1px solid ${C.green}30`, borderRadius:12, padding:20 }}>
          <div style={{ color:C.green, fontWeight:700, marginBottom:12 }}>✓ {results.length} results found</div>
          <div style={{ overflowX:"auto" }}>
            <table style={{ width:"100%", borderCollapse:"collapse", fontSize:11 }}>
              <thead>
                <tr>{["Time","Severity","Rule","Source IP","Host","User","MITRE"].map(h=>(
                  <th key={h} style={{ padding:"8px 10px", textAlign:"left", color:C.muted, borderBottom:`1px solid ${C.border}`, fontSize:10 }}>{h}</th>
                ))}</tr>
              </thead>
              <tbody>
                {results.map(l=>(
                  <tr key={l.id} style={{ borderBottom:`1px solid ${C.border}20` }}>
                    <td style={{ padding:"6px 10px", color:C.muted, fontFamily:"monospace" }}>{new Date(l.ts).toLocaleTimeString()}</td>
                    <td style={{ padding:"6px 10px" }}><GlowBadge sev={l.severity}/></td>
                    <td style={{ padding:"6px 10px", color:C.text }}>{l.rule}</td>
                    <td style={{ padding:"6px 10px", color:C.orange, fontFamily:"monospace" }}>{l.srcIP}</td>
                    <td style={{ padding:"6px 10px", color:C.text, fontFamily:"monospace" }}>{l.host}</td>
                    <td style={{ padding:"6px 10px", color:C.text }}>{l.user}</td>
                    <td style={{ padding:"6px 10px", color:C.purple, fontFamily:"monospace" }}>{l.mitre}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

// ── Page: Threat Intelligence ──────────────────────────────────────────────
function ThreatIntel() {
  const [iocSearch, setIocSearch] = useState("");
  const [iocType, setIocType] = useState("IP");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [notConnected, setNotConnected] = useState(false);

  // No threat-intel feed is connected yet (see feed status below), so there
  // is no real reputation data to look up. Wire this up to a provider like
  // VirusTotal/AbuseIPDB/GreyNoise via Settings → Integrations, then swap
  // this stub for a real API call.
  const enrichIOC = async () => {
    if (!iocSearch) return;
    setResult(null);
    setNotConnected(true);
    return;
    try {
      const resp = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model: "claude-sonnet-4-6",
          max_tokens: 1000,
          system: "You are a threat intelligence analyst. Generate realistic threat intelligence enrichment data in JSON format only. No markdown, no explanation.",
          messages: [{
            role: "user",
            content: `Generate threat intelligence enrichment for this IOC as JSON:
Type: ${iocType}
Value: ${iocSearch}

Return JSON with: reputation_score(0-100), threat_level, categories(array), first_seen, last_seen, country, asn, malware_families(array), verdict, sources(array of TI sources), tags(array), description`
          }]
        })
      });
      const data = await resp.json();
      const raw = data.content?.[0]?.text || "{}";
      const clean = raw.replace(/```json|```/g,"").trim();
      setResult(JSON.parse(clean));
    } catch(e) {
      setResult({ error: "Enrichment failed", verdict: "unknown" });
    }
    setLoading(false);
  };

  const feeds = [
    { name: "VirusTotal", status: "Not Connected", hits: 0, icon: "🦠" },
    { name: "AbuseIPDB", status: "Not Connected", hits: 0, icon: "🌐" },
    { name: "AlienVault OTX", status: "Not Connected", hits: 0, icon: "👽" },
    { name: "GreyNoise", status: "Not Connected", hits: 0, icon: "🔊" },
    { name: "MISP", status: "Not Connected", hits: 0, icon: "📡" },
    { name: "URLHaus", status: "Not Connected", hits: 0, icon: "🔗" },
  ];

  return (
    <div style={{ display:"flex", flexDirection:"column", gap:16 }}>
      {/* IOC Search */}
      <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:12, padding:20 }}>
        <SectionHeader title="IOC Enrichment" subtitle="Search across all threat intelligence feeds"/>
        <div style={{ display:"flex", gap:10 }}>
          <select value={iocType} onChange={e=>setIocType(e.target.value)}
            style={{ background:C.surface, border:`1px solid ${C.border}`, color:C.text, borderRadius:8, padding:"8px 10px", fontSize:12 }}>
            {["IP","Domain","URL","Hash (MD5)","Hash (SHA256)","Email"].map(t=><option key={t}>{t}</option>)}
          </select>
          <input value={iocSearch} onChange={e=>setIocSearch(e.target.value)}
            onKeyDown={e=>e.key==="Enter"&&enrichIOC()}
            placeholder="Enter IP, domain, hash, URL…"
            style={{ flex:1, background:C.surface, border:`1px solid ${C.border}`, color:C.text, borderRadius:8, padding:"8px 12px", fontSize:13, outline:"none", fontFamily:"monospace" }}/>
          <Btn onClick={enrichIOC} variant="primary" style={{ opacity:loading?.6:1 }}>
            {loading ? "⟳ Enriching…" : "🔍 Enrich IOC"}
          </Btn>
        </div>

        {notConnected && (
          <div style={{ marginTop:16 }}>
            <EmptyState icon="🔌" title="No threat intel feed connected"
              subtitle="Connect a provider (VirusTotal, AbuseIPDB, GreyNoise, etc.) below to enrich IOCs with real reputation data." />
          </div>
        )}

        {result && !result.error && (
          <div style={{ marginTop:16, display:"grid", gridTemplateColumns:"1fr 1fr", gap:12 }}>
            <div style={{ background:C.surface, border:`1px solid ${result.verdict==="malicious"?C.red:result.verdict==="suspicious"?C.yellow:C.green}40`, borderRadius:10, padding:16 }}>
              <div style={{ display:"flex", justifyContent:"space-between", alignItems:"center", marginBottom:12 }}>
                <div style={{ color:C.text, fontWeight:700 }}>Threat Assessment</div>
                <div style={{
                  background: result.verdict==="malicious"?C.red+"20":C.green+"20",
                  color: result.verdict==="malicious"?C.red:C.green,
                  border: `1px solid ${result.verdict==="malicious"?C.red:C.green}40`,
                  borderRadius:6, padding:"3px 10px", fontSize:12, fontWeight:700,
                }}>{(result.verdict||"unknown").toUpperCase()}</div>
              </div>
              <div style={{ display:"flex", alignItems:"center", gap:8, marginBottom:8 }}>
                <div style={{ flex:1, height:8, background:C.border, borderRadius:4, overflow:"hidden" }}>
                  <div style={{ height:"100%", width:`${result.reputation_score||0}%`, background:result.reputation_score>70?C.red:result.reputation_score>40?C.yellow:C.green, borderRadius:4 }}/>
                </div>
                <div style={{ color:C.text, fontWeight:700, minWidth:40 }}>{result.reputation_score}/100</div>
              </div>
              <div style={{ color:C.muted, fontSize:12 }}>Risk Score</div>
              {["country","asn","first_seen","last_seen","threat_level"].map(k=>(
                result[k] && <div key={k} style={{ display:"flex", justifyContent:"space-between", padding:"4px 0", fontSize:11 }}>
                  <span style={{ color:C.muted }}>{k.replace("_"," ").toUpperCase()}</span>
                  <span style={{ color:C.text, fontFamily:"monospace" }}>{result[k]}</span>
                </div>
              ))}
            </div>
            <div style={{ background:C.surface, borderRadius:10, padding:16, border:`1px solid ${C.border}` }}>
              <div style={{ color:C.text, fontWeight:700, marginBottom:10 }}>Intelligence Details</div>
              {result.malware_families?.length > 0 && (
                <div style={{ marginBottom:10 }}>
                  <div style={{ color:C.muted, fontSize:11, marginBottom:4 }}>MALWARE FAMILIES</div>
                  <div style={{ display:"flex", flexWrap:"wrap", gap:4 }}>
                    {result.malware_families.map(f=>(
                      <span key={f} style={{ background:C.red+"15", color:C.red, border:`1px solid ${C.red}30`, borderRadius:4, padding:"2px 8px", fontSize:11 }}>{f}</span>
                    ))}
                  </div>
                </div>
              )}
              {result.tags?.length > 0 && (
                <div style={{ marginBottom:10 }}>
                  <div style={{ color:C.muted, fontSize:11, marginBottom:4 }}>TAGS</div>
                  <div style={{ display:"flex", flexWrap:"wrap", gap:4 }}>
                    {result.tags.map(t=>(
                      <span key={t} style={{ background:C.cyan+"15", color:C.cyan, border:`1px solid ${C.cyan}30`, borderRadius:4, padding:"2px 8px", fontSize:11 }}>{t}</span>
                    ))}
                  </div>
                </div>
              )}
              {result.sources?.length > 0 && (
                <div>
                  <div style={{ color:C.muted, fontSize:11, marginBottom:4 }}>SOURCES</div>
                  {result.sources.map(s=>(
                    <div key={s} style={{ color:C.text, fontSize:11, marginBottom:2 }}>• {s}</div>
                  ))}
                </div>
              )}
              {result.description && (
                <div style={{ marginTop:10, color:C.muted, fontSize:11, lineHeight:1.5 }}>{result.description}</div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Feed status */}
      <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:12, padding:20 }}>
        <SectionHeader title="Threat Intelligence Feeds"/>
        <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fill,minmax(200px,1fr))", gap:10 }}>
          {feeds.map(f=>{
            const connected = f.status === "Active";
            return (
              <div key={f.name} style={{ background:C.surface, border:`1px solid ${connected?C.green:C.border}30`, borderRadius:10, padding:14 }}>
                <div style={{ display:"flex", justifyContent:"space-between", alignItems:"center", marginBottom:6 }}>
                  <span style={{ fontSize:18 }}>{f.icon}</span>
                  <LiveDot active={connected}/>
                </div>
                <div style={{ color:C.text, fontWeight:600, fontSize:13 }}>{f.name}</div>
                <div style={{ color:C.muted, fontSize:12, marginTop:2 }}>{f.hits.toLocaleString()} IOC matches</div>
                <div style={{ color:connected?C.green:C.muted, fontSize:11, marginTop:4 }}>● {f.status}</div>
                {!connected && <Btn variant="ghost" style={{ marginTop:8, width:"100%", justifyContent:"center", fontSize:11 }}>Connect</Btn>}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

// ── Page: MITRE ATT&CK Matrix ─────────────────────────────────────────────
function MitreMatrix({ alerts = [] }) {
  const TACTICS_FULL = [
    { id:"TA0001", name:"Initial Access", color: C.red },
    { id:"TA0002", name:"Execution", color: C.orange },
    { id:"TA0003", name:"Persistence", color: C.yellow },
    { id:"TA0004", name:"Privilege Escalation", color: C.orange },
    { id:"TA0005", name:"Defense Evasion", color: C.yellow },
    { id:"TA0006", name:"Credential Access", color: C.red },
    { id:"TA0007", name:"Discovery", color: C.blue },
    { id:"TA0008", name:"Lateral Movement", color: C.purple },
    { id:"TA0009", name:"Collection", color: C.cyan },
    { id:"TA0010", name:"Exfiltration", color: C.red },
    { id:"TA0011", name:"Command & Control", color: C.orange },
    { id:"TA0040", name:"Impact", color: C.red },
  ];

  const TECH_BY_TACTIC = {
    "Initial Access": ["T1190 Exploit Public App","T1566 Phishing","T1078 Valid Accounts","T1133 External Remote"],
    "Execution": ["T1059 Command Scripting","T1053 Scheduled Task","T1203 Exploitation","T1047 WMI"],
    "Persistence": ["T1136 Create Account","T1547 Boot Autostart","T1053 Scheduled Task","T1505 Server Software"],
    "Privilege Escalation": ["T1068 Exploit Vuln","T1078 Valid Accounts","T1134 Access Token","T1548 Abuse Elevation"],
    "Defense Evasion": ["T1055 Process Injection","T1036 Masquerading","T1562 Impair Defenses","T1070 Indicator Removal"],
    "Credential Access": ["T1110 Brute Force","T1003 OS Credential Dump","T1558 Kerberoasting","T1552 Unsecured Creds"],
    "Discovery": ["T1082 System Info","T1046 Network Scan","T1083 File Discovery","T1087 Account Discovery"],
    "Lateral Movement": ["T1021 Remote Services","T1570 Lateral Tool Xfer","T1534 Internal Spearphish","T1550 Use Alt Auth"],
    "Collection": ["T1005 Local Data","T1039 Net Shared Drive","T1074 Data Staged","T1113 Screen Capture"],
    "Exfiltration": ["T1041 C2 Channel","T1048 Alt Protocol","T1567 Web Service","T1537 Cloud Storage"],
    "Command & Control": ["T1071 App Layer Proto","T1095 Non-App Layer","T1572 Protocol Tunnel","T1008 Fallback Channels"],
    "Impact": ["T1486 Data Encrypted","T1485 Data Destruction","T1490 Inhibit Recovery","T1489 Service Stop"],
  };

  // Activity level per technique, derived from how many alerts reference it.
  // With no alerts connected, every cell starts at "none".
  const activityLevel = (techId) => {
    const count = alerts.filter(a => a.mitre === techId).length;
    if (count === 0) return "none";
    if (count < 3) return "low";
    if (count < 8) return "medium";
    if (count < 15) return "high";
    return "critical";
  };

  const colorForLevel = (l) => ({
    none: "transparent", low: C.blue+"40", medium: C.yellow+"60", high: C.orange+"80", critical: C.red
  })[l];

  return (
    <div style={{ overflowX:"auto" }}>
      <div style={{ display:"grid", gridTemplateColumns:"repeat(12,minmax(120px,1fr))", gap:4, minWidth:1400 }}>
        {TACTICS_FULL.map(t=>(
          <div key={t.id}>
            <div style={{ background:t.color+"20", border:`1px solid ${t.color}50`, borderRadius:"8px 8px 0 0", padding:"8px 10px", marginBottom:3 }}>
              <div style={{ color:t.color, fontSize:9, fontWeight:700, letterSpacing:0.5 }}>{t.id}</div>
              <div style={{ color:C.text, fontSize:11, fontWeight:700, lineHeight:1.3 }}>{t.name}</div>
            </div>
            {(TECH_BY_TACTIC[t.name]||[]).map(tech=>{
              const level = activityLevel(tech.split(" ")[0]);
              return (
                <div key={tech} style={{
                  background: colorForLevel(level)||C.card,
                  border: `1px solid ${level==="none"?C.border:t.color+"40"}`,
                  borderRadius:4, padding:"6px 8px", marginBottom:3,
                  cursor:"pointer", fontSize:10, color: level==="none"?C.muted:C.text,
                  fontFamily:"monospace", lineHeight:1.3,
                }}>{tech}</div>
              );
            })}
          </div>
        ))}
      </div>
      <div style={{ display:"flex", gap:12, marginTop:16, justifyContent:"center", flexWrap:"wrap" }}>
        {[["None",C.dim],["Low",C.blue],["Medium",C.yellow],["High",C.orange],["Critical",C.red]].map(([l,c])=>(
          <div key={l} style={{ display:"flex", alignItems:"center", gap:6, fontSize:11 }}>
            <span style={{ width:12, height:12, background:c, borderRadius:2, display:"inline-block" }}/>
            <span style={{ color:C.muted }}>{l}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Page: Case Management ─────────────────────────────────────────────────
function CaseManagement({ alerts }) {
  const [cases, setCases] = useState(() => alerts.slice(0,8).map((a,i)=>({
    caseId: `CASE-${2024000+i}`,
    title: a.rule,
    priority: a.severity,
    analyst: "Unassigned",
    status: "Open",
    alert: a,
    notes: "",
    created: a.ts,
  })));
  const [selected, setSelected] = useState(null);
  const [newCaseMode, setNewCaseMode] = useState(false);

  return (
    <div style={{ display:"flex", gap:16 }}>
      {/* Case list */}
      <div style={{ flex:1, display:"flex", flexDirection:"column", gap:10 }}>
        <div style={{ display:"flex", justifyContent:"space-between", alignItems:"center" }}>
          <div style={{ color:C.text, fontWeight:700, fontSize:16 }}>Cases ({cases.length})</div>
          <Btn variant="primary" onClick={()=>setNewCaseMode(true)}>+ New Case</Btn>
        </div>
        {cases.length === 0 && (
          <EmptyState icon="📋" title="No cases yet" subtitle="Cases are created from alerts, so this fills in once alerts start coming in." />
        )}
        {cases.map(c=>(
          <div key={c.caseId} onClick={()=>setSelected(c)} style={{
            background: C.card, border:`1px solid ${selected?.caseId===c.caseId?C.cyan:C.border}`,
            borderRadius:10, padding:14, cursor:"pointer",
            borderLeft:`3px solid ${SEV[c.priority]?.color||C.muted}`,
          }}>
            <div style={{ display:"flex", justifyContent:"space-between", alignItems:"flex-start" }}>
              <div>
                <div style={{ color:C.cyan, fontFamily:"monospace", fontSize:11 }}>{c.caseId}</div>
                <div style={{ color:C.text, fontWeight:600, fontSize:13, marginTop:2 }}>{c.title}</div>
              </div>
              <GlowBadge sev={c.priority}/>
            </div>
            <div style={{ display:"flex", gap:16, marginTop:8, fontSize:11 }}>
              <span style={{ color:C.muted }}>👤 {c.analyst}</span>
              <span style={{ color:c.status==="Closed"?C.green:c.status==="Open"?C.red:C.yellow }}>{c.status}</span>
              <span style={{ color:C.muted }}>{new Date(c.created).toLocaleDateString()}</span>
            </div>
          </div>
        ))}
      </div>

      {/* Case detail */}
      {selected && (
        <div style={{ width:380, background:C.card, border:`1px solid ${C.border}`, borderRadius:12, padding:20, flexShrink:0 }}>
          <div style={{ display:"flex", justifyContent:"space-between", alignItems:"center", marginBottom:16 }}>
            <div style={{ color:C.cyan, fontFamily:"monospace", fontSize:13 }}>{selected.caseId}</div>
            <button onClick={()=>setSelected(null)} style={{ background:"none", border:"none", color:C.muted, cursor:"pointer", fontSize:16 }}>✕</button>
          </div>
          <div style={{ color:C.text, fontWeight:700, fontSize:15, marginBottom:12 }}>{selected.title}</div>
          {[
            ["Priority", <GlowBadge sev={selected.priority}/>],
            ["Analyst", selected.analyst],
            ["Status", selected.status],
            ["Source IP", selected.alert.srcIP],
            ["Host", selected.alert.host],
            ["MITRE", selected.alert.mitre],
          ].map(([k,v])=>(
            <div key={k} style={{ display:"flex", justifyContent:"space-between", padding:"6px 0", borderBottom:`1px solid ${C.border}20`, fontSize:12 }}>
              <span style={{ color:C.muted }}>{k}</span>
              <span style={{ color:C.text, fontFamily:typeof v==="string"?"monospace":"inherit" }}>{v}</span>
            </div>
          ))}
          <textarea placeholder="Investigation notes…"
            style={{ width:"100%", background:C.surface, border:`1px solid ${C.border}`, color:C.text, borderRadius:8, padding:10, fontSize:12, resize:"vertical", minHeight:80, outline:"none", marginTop:12, boxSizing:"border-box" }}/>
          <div style={{ display:"flex", gap:8, marginTop:10 }}>
            <Btn variant="primary" style={{ flex:1, justifyContent:"center" }}>💾 Save</Btn>
            <Btn variant="ghost" style={{ flex:1, justifyContent:"center" }}>📄 Export PDF</Btn>
          </div>
        </div>
      )}
    </div>
  );
}

// ── Page: Reports ─────────────────────────────────────────────────────────
function Reports({ alerts, logs }) {
  const [reportType, setReportType] = useState("Executive Summary");
  const [report, setReport] = useState("");
  const [loading, setLoading] = useState(false);

  const genReport = async () => {
    setLoading(true);
    setReport("");
    const critCount = alerts.filter(a=>a.severity==="Critical").length;
    const highCount = alerts.filter(a=>a.severity==="High").length;
    const ruleCounts = {};
    alerts.forEach(a => { if (a.rule) ruleCounts[a.rule] = (ruleCounts[a.rule]||0)+1; });
    const topRule = Object.entries(ruleCounts).sort((a,b)=>b[1]-a[1])[0]?.[0] || "N/A";
    const ipCounts = {};
    logs.forEach(l => { if (l.srcIP) ipCounts[l.srcIP] = (ipCounts[l.srcIP]||0)+1; });
    const topIP = Object.entries(ipCounts).sort((a,b)=>b[1]-a[1])[0]?.[0] || "N/A";
    try {
      const resp = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model: "claude-sonnet-4-6",
          max_tokens: 1000,
          system: "You are a CISO writing professional security reports. Write in a professional, executive-friendly tone.",
          messages: [{
            role: "user",
            content: `Generate a ${reportType} security report for today with these stats:
- Total events: ${logs.length}
- Critical alerts: ${critCount}
- High alerts: ${highCount}
- Total incidents: ${alerts.length}
- Top threat: ${topRule}
- Top attacker IP: ${topIP}

Include: Executive Summary, Key Findings, Risk Assessment, Top Threats, Recommendations, and Metrics.`
          }]
        })
      });
      const data = await resp.json();
      setReport(data.content?.[0]?.text || "");
    } catch(e) {
      setReport("Report generation failed. Check API connectivity.");
    }
    setLoading(false);
  };

  const reportTypes = ["Executive Summary","Daily Security Report","Weekly Threat Report","Incident Summary","Compliance Report","Threat Intelligence Report"];

  return (
    <div style={{ display:"flex", flexDirection:"column", gap:16 }}>
      <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:12, padding:20 }}>
        <SectionHeader title="Report Generator" subtitle="AI-powered security reporting"/>
        <div style={{ display:"flex", gap:10, flexWrap:"wrap" }}>
          <select value={reportType} onChange={e=>setReportType(e.target.value)}
            style={{ background:C.surface, border:`1px solid ${C.border}`, color:C.text, borderRadius:8, padding:"8px 10px", fontSize:13, flex:1, minWidth:200 }}>
            {reportTypes.map(t=><option key={t}>{t}</option>)}
          </select>
          <Btn onClick={genReport} variant="primary" style={{ opacity:loading?.6:1 }}>
            {loading ? "⟳ Generating…" : "📊 Generate Report"}
          </Btn>
          {report && <Btn variant="ghost">📄 Export PDF</Btn>}
          {report && <Btn variant="ghost">📊 Export Excel</Btn>}
        </div>
      </div>

      {report && (
        <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:12, padding:24 }}>
          <div style={{ display:"flex", justifyContent:"space-between", alignItems:"center", marginBottom:16, paddingBottom:16, borderBottom:`1px solid ${C.border}` }}>
            <div>
              <div style={{ color:C.text, fontWeight:700, fontSize:18 }}>{reportType}</div>
              <div style={{ color:C.muted, fontSize:12, marginTop:2 }}>Generated {new Date().toLocaleString()} • CyberSOC Platform</div>
            </div>
            <div style={{ display:"flex", gap:8 }}>
              <div style={{ background:`${C.red}20`, border:`1px solid ${C.red}40`, borderRadius:8, padding:"8px 14px", textAlign:"center" }}>
                <div style={{ color:C.red, fontWeight:800, fontSize:20 }}>{alerts.filter(a=>a.severity==="Critical").length}</div>
                <div style={{ color:C.muted, fontSize:10 }}>CRITICAL</div>
              </div>
              <div style={{ background:`${C.orange}20`, border:`1px solid ${C.orange}40`, borderRadius:8, padding:"8px 14px", textAlign:"center" }}>
                <div style={{ color:C.orange, fontWeight:800, fontSize:20 }}>{alerts.filter(a=>a.severity==="High").length}</div>
                <div style={{ color:C.muted, fontSize:10 }}>HIGH</div>
              </div>
            </div>
          </div>
          <div style={{ color:C.text, fontSize:13, lineHeight:1.8, whiteSpace:"pre-wrap" }}>{report}</div>
        </div>
      )}
    </div>
  );
}

// ── Page: Settings / User Management ──────────────────────────────────────
function Settings() {
  const [users, setUsers] = useState([]);
  const [tab, setTab] = useState("Users");

  return (
    <div style={{ display:"flex", flexDirection:"column", gap:16 }}>
      <div style={{ display:"flex", gap:4 }}>
        {["Users","Integrations","Notifications","Audit Log"].map(t=>(
          <Btn key={t} onClick={()=>setTab(t)} variant={tab===t?"active":"ghost"}>{t}</Btn>
        ))}
      </div>

      {tab==="Users" && (
        <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:12, padding:20 }}>
          <SectionHeader title="User Management" subtitle="Role-Based Access Control (RBAC)"
            action={<Btn variant="primary">+ Add User</Btn>}/>
          {users.length === 0 && (
            <EmptyState icon="👤" title="No users configured" subtitle="Add analysts and set their roles to manage access to this platform." />
          )}
          <table style={{ width:"100%", borderCollapse:"collapse", fontSize:13, display: users.length ? "table" : "none" }}>
            <thead>
              <tr>{["Name","Role","Email","Status","MFA","Actions"].map(h=>(
                <th key={h} style={{ padding:"10px 12px", textAlign:"left", color:C.muted, fontWeight:600, borderBottom:`1px solid ${C.border}`, fontSize:11 }}>{h.toUpperCase()}</th>
              ))}</tr>
            </thead>
            <tbody>
              {users.map(u=>(
                <tr key={u.name} style={{ borderBottom:`1px solid ${C.border}20` }}>
                  <td style={{ padding:"12px", color:C.text, fontWeight:600 }}>{u.name}</td>
                  <td style={{ padding:"12px" }}>
                    <span style={{ background:`${C.cyan}15`, color:C.cyan, border:`1px solid ${C.cyan}30`, borderRadius:6, padding:"2px 8px", fontSize:11 }}>{u.role}</span>
                  </td>
                  <td style={{ padding:"12px", color:C.muted, fontFamily:"monospace" }}>{u.email}</td>
                  <td style={{ padding:"12px" }}>
                    <span style={{ color:u.status==="Active"?C.green:C.muted, fontWeight:600, fontSize:12 }}>● {u.status}</span>
                  </td>
                  <td style={{ padding:"12px" }}>
                    <span style={{ color:u.mfa?C.green:C.red, fontSize:12 }}>{u.mfa?"✓ Enabled":"✗ Disabled"}</span>
                  </td>
                  <td style={{ padding:"12px" }}>
                    <div style={{ display:"flex", gap:6 }}>
                      <Btn variant="ghost" style={{ padding:"4px 10px", fontSize:11 }}>Edit</Btn>
                      <Btn variant="danger" style={{ padding:"4px 10px", fontSize:11 }}>Disable</Btn>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab==="Integrations" && (
        <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:12, padding:20 }}>
          <SectionHeader title="Integrations" subtitle="Connected security tools and data sources"/>
          <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fill,minmax(250px,1fr))", gap:10 }}>
            {[
              { name:"Wazuh SIEM", status:"Disconnected", icon:"🛡️", events:"-" },
              { name:"CrowdStrike EDR", status:"Disconnected", icon:"🦅", events:"-" },
              { name:"Microsoft Sentinel", status:"Disconnected", icon:"☁️", events:"-" },
              { name:"AWS CloudTrail", status:"Disconnected", icon:"🌩️", events:"-" },
              { name:"Suricata IDS", status:"Disconnected", icon:"🔍", events:"-" },
              { name:"Zeek Network", status:"Disconnected", icon:"🌐", events:"-" },
              { name:"QRadar", status:"Disconnected", icon:"📡", events:"-" },
              { name:"Elastic SIEM", status:"Disconnected", icon:"🔎", events:"-" },
            ].map(i=>(
              <div key={i.name} style={{ background:C.surface, border:`1px solid ${i.status==="Connected"?C.green:C.border}30`, borderRadius:10, padding:16 }}>
                <div style={{ display:"flex", justifyContent:"space-between", alignItems:"center" }}>
                  <div style={{ fontSize:24 }}>{i.icon}</div>
                  <span style={{ color:i.status==="Connected"?C.green:C.muted, fontSize:11, fontWeight:700 }}>● {i.status}</span>
                </div>
                <div style={{ color:C.text, fontWeight:600, marginTop:8 }}>{i.name}</div>
                <div style={{ color:C.muted, fontSize:11, marginTop:2 }}>{i.events} events ingested</div>
                <Btn variant={i.status==="Connected"?"ghost":"active"} style={{ marginTop:10, width:"100%", justifyContent:"center" }}>
                  {i.status==="Connected"?"Configure":"Connect"}
                </Btn>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab==="Audit Log" && (
        <div style={{ background:C.card, border:`1px solid ${C.border}`, borderRadius:12, padding:20 }}>
          <SectionHeader title="Audit Log" subtitle="Platform activity log"/>
          <div style={{ display:"flex", flexDirection:"column", gap:4 }}>
            <EmptyState icon="🗒️" title="No activity recorded yet" subtitle="Actions like viewing incidents, updating cases, and running hunts will be logged here." />
          </div>
        </div>
      )}
    </div>
  );
}

// ── Nav items ──────────────────────────────────────────────────────────────
const NAV = [
  { id:"dashboard",  label:"Dashboard",         icon:"⚡" },
  { id:"logs",       label:"Live Log Stream",   icon:"📡" },
  { id:"alerts",     label:"Alerts & Incidents",icon:"🚨" },
  { id:"hunting",    label:"Threat Hunting",    icon:"🔍" },
  { id:"intel",      label:"Threat Intelligence",icon:"🎯" },
  { id:"mitre",      label:"MITRE ATT&CK",      icon:"🗺️" },
  { id:"cases",      label:"Case Management",   icon:"📋" },
  { id:"reports",    label:"Reports",           icon:"📊" },
  { id:"settings",   label:"Settings",          icon:"⚙️" },
];

// ── Root App ───────────────────────────────────────────────────────────────
export default function App() {
  const [page, setPage] = useState("dashboard");
  // Real, empty by default — populate these from your actual log/alert
  // source (SIEM, EDR, firewall, etc.). Wire up an ingestion feed here
  // (e.g. a WebSocket or polling call) to push new entries into state
  // with setLogs/setAlerts as they arrive.
  const [logs, setLogs] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [notifications, setNotifications] = useState([]);

  // Auto-dismiss notifications
  useEffect(() => {
    if (notifications.length > 0) {
      const t = setTimeout(() => setNotifications(prev => prev.slice(0,-1)), 4000);
      return () => clearTimeout(t);
    }
  }, [notifications]);

  const critCount = alerts.filter(a=>a.severity==="Critical").length;

  return (
    <div style={{ display:"flex", height:"100vh", background:C.bg, color:C.text, fontFamily:"'Inter',system-ui,sans-serif", overflow:"hidden" }}>
      {/* Sidebar */}
      <div style={{
        width: sidebarCollapsed ? 60 : 220, flexShrink:0,
        background: C.surface, borderRight:`1px solid ${C.border}`,
        display:"flex", flexDirection:"column", transition:"width 0.25s ease", overflow:"hidden",
      }}>
        {/* Logo */}
        <div style={{ padding:"18px 16px", borderBottom:`1px solid ${C.border}`, display:"flex", alignItems:"center", gap:10, overflow:"hidden" }}>
          <div style={{ width:32, height:32, borderRadius:8, background:`linear-gradient(135deg,${C.cyan},${C.blue})`, display:"flex", alignItems:"center", justifyContent:"center", flexShrink:0, fontSize:16 }}>🛡️</div>
          {!sidebarCollapsed && <div style={{ overflow:"hidden" }}>
            <div style={{ color:C.cyan, fontWeight:800, fontSize:14, whiteSpace:"nowrap" }}>CyberSOC</div>
            <div style={{ color:C.muted, fontSize:10, whiteSpace:"nowrap" }}>Security Operations</div>
          </div>}
        </div>

        {/* Nav */}
        <nav style={{ flex:1, padding:"10px 8px", overflowY:"auto" }}>
          {NAV.map(n=>(
            <div key={n.id} onClick={()=>setPage(n.id)} style={{
              display:"flex", alignItems:"center", gap:10, padding:"10px 10px",
              borderRadius:8, cursor:"pointer", marginBottom:2,
              background: page===n.id ? `${C.cyan}15` : "transparent",
              border: `1px solid ${page===n.id?C.cyan+"40":"transparent"}`,
              transition:"all 0.15s", overflow:"hidden",
            }}>
              <span style={{ fontSize:16, flexShrink:0 }}>{n.icon}</span>
              {!sidebarCollapsed && <span style={{ fontSize:13, color:page===n.id?C.cyan:C.muted, fontWeight:page===n.id?600:400, whiteSpace:"nowrap" }}>{n.label}</span>}
              {!sidebarCollapsed && n.id==="alerts" && critCount>0 && (
                <span style={{ marginLeft:"auto", background:C.red, color:"#fff", borderRadius:10, padding:"1px 7px", fontSize:10, fontWeight:700, flexShrink:0 }}>{critCount}</span>
              )}
            </div>
          ))}
        </nav>

        {/* Collapse toggle */}
        <div onClick={()=>setSidebarCollapsed(!sidebarCollapsed)} style={{ padding:12, borderTop:`1px solid ${C.border}`, cursor:"pointer", textAlign:"center", color:C.muted, fontSize:12 }}>
          {sidebarCollapsed ? "▶" : "◀"}
        </div>
      </div>

      {/* Main */}
      <div style={{ flex:1, display:"flex", flexDirection:"column", overflow:"hidden" }}>
        {/* Topbar */}
        <div style={{ height:56, flexShrink:0, background:C.surface, borderBottom:`1px solid ${C.border}`, display:"flex", alignItems:"center", padding:"0 20px", gap:16 }}>
          <div style={{ flex:1, display:"flex", alignItems:"center", gap:8 }}>
            <LiveDot active={true}/>
            <span style={{ color:C.muted, fontSize:12 }}>LIVE</span>
            <span style={{ color:C.cyan, fontSize:13, fontWeight:700 }}>{logs.length.toLocaleString()} events ingested</span>
          </div>
          <div style={{ display:"flex", alignItems:"center", gap:8 }}>
            {critCount > 0 && (
              <div style={{ background:`${C.red}20`, border:`1px solid ${C.red}40`, borderRadius:8, padding:"4px 12px", display:"flex", alignItems:"center", gap:6 }}>
                <span style={{ color:C.red, fontSize:12, fontWeight:700 }}>🚨 {critCount} CRITICAL</span>
              </div>
            )}
            <div style={{ width:32, height:32, borderRadius:"50%", background:`${C.cyan}20`, border:`1px solid ${C.cyan}40`, display:"flex", alignItems:"center", justifyContent:"center", color:C.cyan, fontSize:14 }}>👤</div>
            <div style={{ fontSize:12 }}>
              <div style={{ color:C.text, fontWeight:600 }}>SOC Analyst</div>
              <div style={{ color:C.muted, fontSize:10 }}>Tier 2</div>
            </div>
          </div>
        </div>

        {/* Content */}
        <div style={{ flex:1, overflowY:"auto", padding:20 }}>
          {page==="dashboard" && <Dashboard logs={logs} alerts={alerts}/>}
          {page==="logs" && <LiveLogs logs={logs}/>}
          {page==="alerts" && <Alerts alerts={alerts} onSelect={setSelectedAlert}/>}
          {page==="hunting" && <ThreatHunting logs={logs}/>}
          {page==="intel" && <ThreatIntel/>}
          {page==="mitre" && (
            <div>
              <SectionHeader title="MITRE ATT&CK Matrix" subtitle="Live coverage map based on active detections"/>
              <MitreMatrix alerts={alerts}/>
            </div>
          )}
          {page==="cases" && <CaseManagement alerts={alerts}/>}
          {page==="reports" && <Reports alerts={alerts} logs={logs}/>}
          {page==="settings" && <Settings/>}
        </div>
      </div>

      {/* Incident Detail Modal */}
      {selectedAlert && (
        <IncidentDetail alert={selectedAlert} onClose={()=>setSelectedAlert(null)}/>
      )}

      {/* Toast notifications */}
      <div style={{ position:"fixed", top:70, right:20, display:"flex", flexDirection:"column", gap:8, zIndex:2000, pointerEvents:"none" }}>
        {notifications.map(n=>(
          <div key={n.id} style={{
            background: C.surface, border:`1px solid ${SEV[n.severity]?.color||C.border}60`,
            borderRadius:10, padding:"12px 16px", minWidth:300, maxWidth:360,
            borderLeft:`3px solid ${SEV[n.severity]?.color||C.muted}`,
            animation:"slideIn 0.3s ease", boxShadow:`0 4px 20px rgba(0,0,0,0.5)`,
          }}>
            <div style={{ display:"flex", justifyContent:"space-between", alignItems:"center" }}>
              <GlowBadge sev={n.severity}/>
              <span style={{ color:C.muted, fontSize:10, fontFamily:"monospace" }}>{new Date().toLocaleTimeString()}</span>
            </div>
            <div style={{ color:C.text, fontWeight:600, fontSize:13, marginTop:6 }}>{n.rule}</div>
            <div style={{ color:C.muted, fontSize:11, marginTop:2, fontFamily:"monospace" }}>{n.srcIP} → {n.host}</div>
          </div>
        ))}
        <style>{`@keyframes slideIn{from{transform:translateX(120%);opacity:0}to{transform:translateX(0);opacity:1}}`}</style>
      </div>
    </div>
  );
}
