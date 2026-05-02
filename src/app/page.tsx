"use client";
import { useState } from "react";
import { AnalysisResult } from "@/lib/types";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ShieldAlert, ShieldCheck, AlertTriangle, FileText, Upload, Download, Mail, Activity, Link2, Paperclip, AlertOctagon, Globe, Info, CheckCircle2 } from "lucide-react";
import { motion, AnimatePresence } from "framer-motion";

// Colour helpers
const col = {
  verdict: (v?: string) => v === "Safe" ? "text-emerald-400" : v === "High Risk" ? "text-red-500" : "text-orange-400",
  badge:   (v?: string) => v === "Safe" ? "bg-emerald-500/20 text-emerald-400 border-emerald-500/30" : v === "High Risk" ? "bg-red-600/20 text-red-400 border-red-600/30" : "bg-orange-500/20 text-orange-400 border-orange-500/30",
  bar:     (s: number) => s > 60 ? "[&>div]:bg-red-500" : s > 30 ? "[&>div]:bg-orange-500" : "[&>div]:bg-emerald-500",
  sev:     (s: string) => ({ Critical:"bg-red-600/20 text-red-400 border-red-600/30", High:"bg-orange-500/20 text-orange-400 border-orange-500/30", Medium:"bg-yellow-500/20 text-yellow-400 border-yellow-500/30", Low:"bg-blue-500/20 text-blue-400 border-blue-500/30" }[s] ?? "bg-slate-700 text-slate-300"),
  link:    (r: string) => r === "Malicious" ? "bg-red-600/20 text-red-400 border-red-600/30" : r === "Suspicious" ? "bg-orange-500/20 text-orange-400 border-orange-500/30" : "bg-emerald-500/20 text-emerald-400 border-emerald-500/30",
  auth:    (r: string) => r === "Pass" ? "bg-emerald-500/20 text-emerald-400 border-emerald-500/30" : (r === "Fail" || r === "Softfail") ? "bg-red-500/20 text-red-400 border-red-500/30" : "bg-slate-700/50 text-slate-400 border-slate-600",
};

const VerdictIcon = ({ v }: { v?: string }) =>
  v === "Safe" ? <ShieldCheck className="w-8 h-8 text-emerald-400" /> :
  v === "High Risk" ? <ShieldAlert className="w-8 h-8 text-red-500" /> :
  <AlertTriangle className="w-8 h-8 text-orange-400" />;

export default function Home() {
  const [rawEmail, setRawEmail] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState("paste");

  const handleTabChange = (value: string) => {
    setActiveTab(value);
    if (value === "paste") setFile(null);
    if (value === "upload") setRawEmail("");
  };

  const analyze = async () => {
    if (activeTab === "paste" && !rawEmail) { setError("Please paste raw email content."); return; }
    if (activeTab === "upload" && !file) { setError("Please upload an .eml file."); return; }
    
    setLoading(true); setError(null); setResult(null);
    try {
      const fd = new FormData();
      if (activeTab === "upload" && file) fd.append("file", file);
      if (activeTab === "paste" && rawEmail) fd.append("rawEmail", rawEmail);
      const res = await fetch("/api/analyze-email", { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Analysis failed.");
      setResult(data);
    } catch (e: any) { setError(e.message); }
    finally { setLoading(false); }
  };

  const downloadPDF = async () => {
    if (!result) return;
    try {
      const res = await fetch("/api/generate-report", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(result) });
      if (!res.ok) throw new Error();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(await res.blob());
      a.download = `InboxIntel-${Date.now()}.pdf`;
      a.click();
    } catch { alert("Failed to generate PDF."); }
  };

  const fr = result?.finalResult;
  const isSafe = fr === "Safe";
  const isRisky = fr === "Suspicious" || fr === "High Risk";

  return (
    <main className="container mx-auto px-4 py-8 max-w-6xl">
      {/* Hero */}
      <motion.div initial={{ opacity:0, y:-20 }} animate={{ opacity:1, y:0 }} className="flex flex-col items-center mb-12 text-center">
        <div className="flex items-center justify-center mb-6">
          <img src="/logo.png" alt="MailboxIntel Logo" className="h-24 md:h-32 object-contain" />
        </div>
        <p className="text-slate-400 max-w-2xl text-lg">Advanced Email Threat Intelligence — detect phishing, scams, spoofed domains and malicious links.</p>
      </motion.div>

      {/* Input card */}
      <motion.div initial={{ opacity:0, y:20 }} animate={{ opacity:1, y:0 }} transition={{ delay:0.1 }}>
        <Card className="bg-slate-900/40 border-slate-800/60 backdrop-blur-xl shadow-2xl mb-8">
          <CardHeader>
            <CardTitle className="text-xl flex items-center gap-2"><Mail className="w-5 h-5 text-blue-400" />Email Source Input</CardTitle>
            <CardDescription className="text-slate-400">Paste raw email (including headers) or upload an .eml file.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-6">
            <Tabs value={activeTab} onValueChange={handleTabChange} className="w-full">
              <TabsList className="grid w-full max-w-md grid-cols-2 bg-slate-950/50 mb-6">
                <TabsTrigger value="paste">Paste Raw Email</TabsTrigger>
                <TabsTrigger value="upload">Upload .eml File</TabsTrigger>
              </TabsList>
              <TabsContent value="paste">
                <Textarea placeholder="Paste complete raw email including all headers here..." className="min-h-[220px] font-mono text-xs bg-slate-950/50 border-slate-800 text-slate-300 focus-visible:ring-blue-500/50 resize-y" value={rawEmail} onChange={e => setRawEmail(e.target.value)} />
              </TabsContent>
              <TabsContent value="upload">
                <div className="relative flex flex-col items-center justify-center w-full h-44 border-2 border-dashed rounded-lg border-slate-700 bg-slate-950/30 hover:bg-slate-900/50 transition-colors">
                  <Upload className="w-10 h-10 mb-3 text-slate-400" />
                  <p className="text-sm text-slate-300"><span className="font-semibold">Click to upload</span> or drag &amp; drop</p>
                  <p className="text-xs text-slate-500 mt-1">.eml files only · max 2 MB</p>
                  <Input id="eml-input" type="file" accept=".eml" className="hidden" onChange={e => setFile(e.target.files?.[0] || null)} />
                  <label htmlFor="eml-input" className="absolute inset-0 cursor-pointer" />
                </div>
                {file && <div className="flex items-center gap-2 mt-3 p-3 rounded-md bg-blue-500/10 border border-blue-500/20 text-blue-300"><FileText className="w-4 h-4" /><span className="text-sm font-medium">{file.name}</span><span className="text-xs opacity-70">({(file.size/1024).toFixed(1)} KB)</span></div>}
              </TabsContent>
            </Tabs>
            {error && <div className="p-3 text-sm rounded-md bg-red-500/10 border border-red-500/20 text-red-400 flex items-center gap-2"><AlertOctagon className="w-4 h-4 shrink-0" />{error}</div>}
            <Button onClick={analyze} disabled={loading} className="w-full sm:w-auto bg-blue-600 hover:bg-blue-500 text-white shadow-[0_0_20px_rgba(37,99,235,0.4)]">
              {loading ? <><Activity className="w-4 h-4 mr-2 animate-spin" />Analysing…</> : <><ShieldAlert className="w-4 h-4 mr-2" />Run Security Analysis</>}
            </Button>
          </CardContent>
        </Card>
      </motion.div>

      {/* Results */}
      <AnimatePresence>
        {result && (
          <motion.div initial={{ opacity:0, scale:0.97 }} animate={{ opacity:1, scale:1 }} className="space-y-8">

            {/* Top row */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
              <Card className="bg-slate-900/60 border-slate-800/80 backdrop-blur-md relative overflow-hidden">
                <div className={`absolute top-0 left-0 w-1 h-full ${isSafe ? "bg-emerald-500" : fr === "High Risk" ? "bg-red-600" : "bg-orange-500"}`} />
                <CardHeader className="pb-2"><CardTitle className="text-xs text-slate-400 tracking-widest uppercase">Final Verdict</CardTitle></CardHeader>
                <CardContent className="flex items-center gap-4">
                  <VerdictIcon v={fr} />
                  <div><div className={`text-2xl font-bold ${col.verdict(fr)}`}>{fr}</div>{!isSafe && <p className="text-sm text-slate-400">{result.spamCategory}</p>}</div>
                </CardContent>
              </Card>

              <Card className="bg-slate-900/60 border-slate-800/80 backdrop-blur-md">
                <CardHeader className="pb-2"><CardTitle className="text-xs text-slate-400 tracking-widest uppercase">Threat Score</CardTitle></CardHeader>
                <CardContent>
                  <div className="flex items-end gap-2 mb-3"><span className={`text-4xl font-bold ${col.verdict(fr)}`}>{result.threatScore}</span><span className="text-slate-500 mb-1">/ 100</span></div>
                  <Progress value={result.threatScore} className={`h-2 ${col.bar(result.threatScore)}`} />
                  <p className="text-xs text-slate-500 mt-2">0–30 Safe · 31–60 Suspicious · 61–100 High Risk</p>
                </CardContent>
              </Card>

              <Card className="bg-slate-900/60 border-slate-800/80 backdrop-blur-md">
                <CardHeader className="pb-2"><CardTitle className="text-xs text-slate-400 tracking-widest uppercase">Report</CardTitle></CardHeader>
                <CardContent className="flex flex-col gap-3 pt-2">
                  <Badge className={`w-fit text-sm px-3 py-1 border ${col.badge(fr)}`}>{fr}</Badge>
                  <Button variant="outline" onClick={downloadPDF} className="w-full sm:w-auto border-slate-700 hover:bg-slate-800 hover:text-white"><Download className="w-4 h-4 mr-2" />Download PDF Report</Button>
                </CardContent>
              </Card>
            </div>

            {/* Summary banner */}
            <Card className="bg-slate-900/40 border-slate-800/60 backdrop-blur-md">
              <CardContent className="pt-5 flex gap-3 items-start">
                <Info className="w-5 h-5 text-blue-400 shrink-0 mt-0.5" />
                <div>
                  <p className="text-sm text-slate-300">{result.summary}</p>
                  {isSafe && result.safeSummary && <p className="text-sm text-emerald-400 mt-1 flex items-center gap-1"><CheckCircle2 className="w-4 h-4" />{result.safeSummary}</p>}
                </div>
              </CardContent>
            </Card>

            {/* Two-column */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
              {/* LEFT */}
              <div className="space-y-8">
                {/* Metadata */}
                <Card className="bg-slate-900/40 border-slate-800/60 backdrop-blur-md">
                  <CardHeader><CardTitle className="text-base flex items-center gap-2"><Mail className="w-4 h-4 text-indigo-400" />Email Metadata</CardTitle></CardHeader>
                  <CardContent>
                    <dl className="space-y-3 text-sm">
                      {([["Subject",result.subject],["Sender",result.sender],["Receiver",result.receiver],["Date",result.timestamp?new Date(result.timestamp).toLocaleString():"N/A"],["Sender Domain",result.senderDomain||"Unknown"],["Origin IP",result.originIp]] as [string,string][]).map(([l,v])=>(
                        <div key={l} className="flex flex-col sm:flex-row sm:justify-between border-b border-slate-800/60 pb-2 gap-1 sm:gap-4">
                          <dt className="text-slate-400 shrink-0">{l}</dt>
                          <dd className="text-slate-200 sm:text-right break-all">{v||"N/A"}</dd>
                        </div>
                      ))}
                    </dl>
                  </CardContent>
                </Card>

                {/* Domain */}
                <Card className="bg-slate-900/40 border-slate-800/60 backdrop-blur-md">
                  <CardHeader><CardTitle className="text-base flex items-center gap-2"><Globe className="w-4 h-4 text-indigo-400" />Domain Analysis</CardTitle></CardHeader>
                  <CardContent className="space-y-4">
                    {result.domainAnalysis ? (<>
                      <div className="flex items-center justify-between">
                        <span className="text-sm text-slate-400">Domain Status</span>
                        <Badge className={`border ${result.domainAnalysis.domainStatus==="Legitimate"?"bg-emerald-500/20 text-emerald-400 border-emerald-500/30":"bg-orange-500/20 text-orange-400 border-orange-500/30"}`}>{result.domainAnalysis.domainStatus}</Badge>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-sm text-slate-400">Domain Risk Score</span>
                        <span className="text-sm font-bold text-slate-200">{result.domainAnalysis.domainRiskScore} / 100</span>
                      </div>
                      <div className="grid grid-cols-1 min-[400px]:grid-cols-3 gap-2">
                        {(["spfResult","dkimResult","dmarcResult"] as const).map(k=>(
                          <div key={k} className="text-center p-2 rounded bg-slate-950/50 border border-slate-800">
                            <p className="text-xs text-slate-500 mb-1">{k.replace("Result","").toUpperCase()}</p>
                            <Badge className={`text-xs border ${col.auth(result.domainAnalysis![k])}`}>{result.domainAnalysis![k]}</Badge>
                          </div>
                        ))}
                      </div>
                      {result.domainAnalysis.domainReason && <p className="text-xs text-slate-400 leading-relaxed">{result.domainAnalysis.domainReason}</p>}
                    </>) : <p className="text-sm text-slate-400">No domain analysis available.</p>}
                  </CardContent>
                </Card>

                {/* Headers */}
                <Card className="bg-slate-900/40 border-slate-800/60 backdrop-blur-md">
                  <CardHeader><CardTitle className="text-base flex items-center gap-2"><Activity className="w-4 h-4 text-indigo-400" />Header Analysis</CardTitle></CardHeader>
                  <CardContent>
                    {result.headerFindings.length>0
                      ? <ul className="space-y-2">{result.headerFindings.map((f,i)=><li key={i} className="flex items-start gap-2 text-sm text-red-400 bg-red-500/10 p-2 rounded border border-red-500/20"><AlertTriangle className="w-4 h-4 mt-0.5 shrink-0"/>{f}</li>)}</ul>
                      : <div className="flex items-center gap-2 text-sm text-emerald-400 bg-emerald-500/10 p-3 rounded border border-emerald-500/20"><ShieldCheck className="w-4 h-4"/>No header anomalies detected.</div>}
                  </CardContent>
                </Card>
              </div>

              {/* RIGHT */}
              <div className="space-y-8">
                {/* Conditional: suspicious reasons only for non-safe */}
                {isRisky && result.showSuspiciousSection && (
                  <Card className="bg-slate-900/40 border-slate-800/60 backdrop-blur-md">
                    <CardHeader>
                      <CardTitle className="text-base flex items-center gap-2"><ShieldAlert className="w-4 h-4 text-red-400"/>Why This Email Is Suspicious</CardTitle>
                      <CardDescription className="text-slate-400">Every detected risk factor listed below.</CardDescription>
                    </CardHeader>
                    <CardContent>
                      {(result.suspiciousReasons??[]).length===0
                        ? <p className="text-sm text-slate-400">No specific indicators found despite elevated score.</p>
                        : <div className="space-y-3">{result.suspiciousReasons.map((r,i)=>(
                            <div key={i} className="p-3 rounded-md bg-slate-950/50 border border-slate-800">
                              <div className="flex items-center justify-between mb-1">
                                <p className="text-sm font-medium text-slate-200">{r.reason}</p>
                                <Badge className={`text-xs border ml-2 shrink-0 ${col.sev(r.severity)}`}>{r.severity}</Badge>
                              </div>
                              <p className="text-xs text-slate-400 leading-relaxed">{r.explanation}</p>
                            </div>
                          ))}</div>}
                    </CardContent>
                  </Card>
                )}

                {/* Safe-only: green summary */}
                {isSafe && (
                  <Card className="bg-slate-900/40 border-emerald-800/30 backdrop-blur-md">
                    <CardHeader><CardTitle className="text-base flex items-center gap-2"><ShieldCheck className="w-4 h-4 text-emerald-400"/>Email Safety Summary</CardTitle></CardHeader>
                    <CardContent>
                      <div className="flex items-start gap-3 p-3 rounded-md bg-emerald-500/10 border border-emerald-500/20">
                        <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5"/>
                        <p className="text-sm text-emerald-300 leading-relaxed">{result.safeSummary || "No major phishing, scam, or suspicious indicators were detected in this email."}</p>
                      </div>
                    </CardContent>
                  </Card>
                )}

                {/* Suspicious keywords */}
                <Card className="bg-slate-900/40 border-slate-800/60 backdrop-blur-md">
                  <CardHeader><CardTitle className="text-base flex items-center gap-2"><FileText className="w-4 h-4 text-purple-400"/>Suspicious Keywords</CardTitle></CardHeader>
                  <CardContent>
                    {result.suspiciousKeywords.length>0
                      ? <div className="flex flex-wrap gap-2">{result.suspiciousKeywords.map((kw,i)=><Badge key={i} className="bg-red-500/20 text-red-400 border border-red-500/30">{kw}</Badge>)}</div>
                      : <p className="text-sm text-slate-400">No suspicious keywords detected.</p>}
                  </CardContent>
                </Card>

                {/* Recommendations */}
                <Card className="bg-slate-900/40 border-slate-800/60 backdrop-blur-md">
                  <CardHeader><CardTitle className="text-base flex items-center gap-2"><ShieldCheck className="w-4 h-4 text-blue-400"/>Recommendations</CardTitle></CardHeader>
                  <CardContent>
                    <ul className="space-y-2">{result.recommendations.map((r,i)=><li key={i} className="flex items-start gap-2 text-sm text-slate-300"><div className="w-1.5 h-1.5 rounded-full bg-blue-500 mt-1.5 shrink-0"/>{r}</li>)}</ul>
                  </CardContent>
                </Card>
              </div>
            </div>

            {/* Suspicious links — only when risky */}
            {isRisky && (result.linkAnalysisSummary?.suspiciousLinks?.length>0 || result.linkAnalysisSummary?.maliciousLinks?.length>0) && (
              <Card className="bg-slate-900/40 border-red-900/30 backdrop-blur-md">
                <CardHeader>
                  <CardTitle className="text-base flex items-center gap-2"><Link2 className="w-4 h-4 text-red-400"/>Suspicious Links
                    <Badge className="ml-2 bg-red-600/20 text-red-400 border-red-600/30 border">{(result.linkAnalysisSummary.suspiciousLinks.length+result.linkAnalysisSummary.maliciousLinks.length)} risky</Badge>
                  </CardTitle>
                  <CardDescription className="text-slate-400">Links that may lead to phishing pages or malicious destinations.</CardDescription>
                </CardHeader>
                <CardContent className="space-y-3">
                  {[...result.linkAnalysisSummary.maliciousLinks,...result.linkAnalysisSummary.suspiciousLinks].map((l,i)=>(
                    <div key={i} className="p-3 rounded-md bg-slate-950/60 border border-slate-800">
                      <div className="flex items-center justify-between mb-2">
                        <span className="font-mono text-xs text-slate-300 break-all mr-2">{l.domain||l.url}</span>
                        <Badge className={`text-xs border shrink-0 ${col.link(l.riskLevel)}`}>{l.riskLevel}</Badge>
                      </div>
                      <ul className="space-y-1">{l.reasons.map((r,j)=><li key={j} className="text-xs text-slate-400 flex items-start gap-1"><span className="text-orange-400 shrink-0">›</span>{r}</li>)}</ul>
                    </div>
                  ))}
                </CardContent>
              </Card>
            )}

            {/* All links table */}
            <Card className="bg-slate-900/40 border-slate-800/60 backdrop-blur-md">
              <CardHeader>
                <CardTitle className="text-base flex items-center gap-2"><Link2 className="w-4 h-4 text-purple-400"/>All Links Analysed
                  <Badge variant="outline" className="ml-2 bg-slate-800 text-slate-300">{result.linkAnalysisSummary?.totalLinksFound??0} found</Badge>
                </CardTitle>
              </CardHeader>
              <CardContent>
                {!result.linkAnalysisSummary?.totalLinksFound
                  ? <p className="text-sm text-slate-400">No links found in this email.</p>
                  : <div className="overflow-x-auto"><Table>
                      <TableHeader>
                        <TableRow className="border-slate-800 hover:bg-transparent">
                          <TableHead className="text-slate-400">Domain</TableHead>
                          <TableHead className="text-slate-400">Risk</TableHead>
                          <TableHead className="text-slate-400">HTTPS</TableHead>
                          <TableHead className="text-slate-400">Shortened</TableHead>
                          <TableHead className="text-slate-400">Reason</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {result.linkAnalysis.map((l,i)=>(
                          <TableRow key={i} className="border-slate-800 hover:bg-slate-800/30">
                            <TableCell className="text-slate-300 font-mono text-xs max-w-[160px] truncate">{l.domain||l.url}</TableCell>
                            <TableCell><Badge className={`text-xs border ${col.link(l.riskLevel)}`}>{l.riskLevel}</Badge></TableCell>
                            <TableCell className="text-xs">{l.isHttps?<span className="text-emerald-400">Yes</span>:<span className="text-red-400">No</span>}</TableCell>
                            <TableCell className="text-xs text-slate-400">{l.isShortened?"Yes":"No"}</TableCell>
                            <TableCell className="text-xs text-slate-400 max-w-[200px]">{l.reasons[0]}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table></div>}
              </CardContent>
            </Card>

            {/* Attachments */}
            <Card className="bg-slate-900/40 border-slate-800/60 backdrop-blur-md">
              <CardHeader><CardTitle className="text-base flex items-center gap-2"><Paperclip className="w-4 h-4 text-purple-400"/>Attachment Analysis</CardTitle></CardHeader>
              <CardContent>
                {result.attachments.length===0
                  ? <p className="text-sm text-slate-400">No attachments found.</p>
                  : <Table><TableHeader><TableRow className="border-slate-800 hover:bg-transparent"><TableHead className="text-slate-400">Filename</TableHead><TableHead className="text-slate-400">Extension</TableHead><TableHead className="text-slate-400">Risk</TableHead></TableRow></TableHeader>
                      <TableBody>{result.attachments.map((a,i)=><TableRow key={i} className="border-slate-800 hover:bg-slate-800/30"><TableCell className="text-slate-300 font-medium">{a.filename}</TableCell><TableCell className="text-slate-400">{a.extension}</TableCell><TableCell>{a.isRisky?<Badge className="bg-red-500/20 text-red-400 border-red-500/30">High Risk</Badge>:<Badge className="bg-emerald-500/20 text-emerald-400 border-emerald-500/30">Safe</Badge>}</TableCell></TableRow>)}</TableBody>
                    </Table>}
              </CardContent>
            </Card>

            {/* Raw headers */}
            <details>
              <summary className="cursor-pointer text-sm text-slate-400 hover:text-slate-200 p-4 rounded-lg border border-slate-800 bg-slate-900/40 list-none flex items-center gap-2">
                <Activity className="w-4 h-4"/>View Raw Parsed Headers
              </summary>
              <div className="mt-2 bg-black/50 p-4 rounded-md overflow-auto max-h-72 border border-slate-800">
                <pre className="text-xs font-mono text-slate-400 whitespace-pre-wrap">{JSON.stringify(result.headers,null,2)}</pre>
              </div>
            </details>

          </motion.div>
        )}
      </AnimatePresence>
    </main>
  );
}
