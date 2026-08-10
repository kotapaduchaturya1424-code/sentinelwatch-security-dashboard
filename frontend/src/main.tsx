import { useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { Activity, AlertTriangle, ShieldCheck, Wifi } from 'lucide-react'
import './styles.css'

type Alert = {id:string; title:string; severity:string; confidence:number; source_ip:string; first_seen:string; last_seen:string; event_count:number; description:string; recommendation:string}
type Overview = {events_processed:number; active_alerts:number; critical_alerts:number; unique_ips:number; alerts:Alert[]}
const API = import.meta.env.VITE_API_URL || 'http://localhost:8000'

function App() {
  const [data, setData] = useState<Overview | null>(null)
  const [loading, setLoading] = useState(false)
  const load = async (demo=false) => { setLoading(true); try { const endpoint=demo?'/api/demo/load':'/api/overview'; const res=await fetch(API+endpoint,{method:demo?'POST':'GET'}); setData(await res.json()) } finally {setLoading(false)} }
  useEffect(()=>{load()},[])
  const cards = data ? [[Activity,'Events analyzed',data.events_processed], [AlertTriangle,'Active detections',data.active_alerts], [ShieldCheck,'Critical alerts',data.critical_alerts], [Wifi,'Unique sources',data.unique_ips]] : []
  return <main><nav><div className="brand"><ShieldCheck size={25}/> SentinelWatch <span>DEFENSIVE ANALYTICS</span></div><button onClick={()=>load(true)} disabled={loading}>{loading?'Loading…':'Load demo incident'}</button></nav>
    <section className="hero"><p className="eyebrow">SECURITY OPERATIONS CENTER</p><h1>Turn raw telemetry into <em>actionable</em> defense.</h1><p>Explainable detections designed to help analysts identify suspicious activity quickly.</p></section>
    {!data && <div className="empty">Connect the API or load the demo incident.</div>}
    {data && <><section className="metrics">{cards.map(([Icon,label,value]:any)=><article className="metric" key={label}><Icon/><p>{label}</p><strong>{value}</strong></article>)}</section>
    <section className="panel"><header><div><p className="eyebrow">PRIORITIZED QUEUE</p><h2>Detection findings</h2></div><span className="status">● LIVE ANALYSIS</span></header>
    {data.alerts.length ? <div className="alerts">{data.alerts.map(alert=><article className="alert" key={alert.id}><div className={'severity '+alert.severity}>{alert.severity}</div><div className="content"><h3>{alert.title}</h3><p>{alert.description}</p><small>Source <b>{alert.source_ip}</b> · {alert.event_count} events · confidence {alert.confidence}%</small></div><div className="response"><b>Suggested response</b><p>{alert.recommendation}</p></div></article>)}</div> : <div className="empty">No active detections. Load the demo dataset to inspect an incident.</div>}</section></>}
    <footer>SentinelWatch · Portfolio demonstration · Analyze only data you are authorized to review.</footer>
  </main>
}
createRoot(document.getElementById('root')!).render(<App />)
