
const test=require("node:test");const assert=require("node:assert/strict");const L=require("../src/logic.js");
const HEADERS=["Received: from mx.example.com by dest.example.com; Fri, 23 Oct 2026 10:02:00 +0000","Received: from origin.example.com by mx.example.com; Fri, 23 Oct 2026 10:00:00 +0000","From: Sender <sender@example.com>","Return-Path: <bounce@example.com>","Authentication-Results: dest.example.com; spf=pass dkim=pass header.d=example.com dmarc=pass","Subject: Hello","X-Spam-Status: No, score=0.1"].join("\n");
test("header parsing unfolds and groups",()=>{const h=L.parseHeaders(HEADERS);assert.equal(h.map["received"].length,2);assert.equal(h.map["subject"][0],"Hello");});
test("ignore header-like lines in a forwarded message body",()=>{
  for(const newline of ["\n","\r\n"]){
    const raw=["Subject: Forwarded","",HEADERS.replaceAll("\n",newline)].join(newline);
    assert.equal(L.parseHops(raw).hops.length,0);
    assert.ok(!L.parseAuthResults(raw).spf);
    assert.equal(L.spamInfo(raw).spamStatus,null);
  }
});
test("hop ordering and delay",()=>{const r=L.parseHops(HEADERS);assert.equal(r.hops[0].from,"origin.example.com");assert.equal(r.totalSeconds,120);assert.equal(r.hops[1].delaySeconds,120);assert.equal(r.slowHops.length,1);});
test("auth results parsing",()=>{const a=L.parseAuthResults(HEADERS);assert.equal(a.spf,"pass");assert.equal(a.dkim,"pass");assert.equal(a.dmarc,"pass");assert.equal(a.dkimDomain,"example.com");});
test("alignment check",()=>{const al=L.checkAlignment(L.parseHeaders(HEADERS));assert.equal(al.spfAligned,true);assert.equal(al.dkimAligned,true);assert.equal(al.fromDomain,"example.com");});
test("misalignment detected",()=>{const bad=HEADERS.replace("bounce@example.com","bounce@example.org");const al=L.checkAlignment(L.parseHeaders(bad));assert.equal(al.spfAligned,false);});
test("redaction masks email local and IP",()=>{const out=L.redactText("from user@example.com at 192.168.10.25 done");assert.match(out,/u\*\*\*@example\.com/);assert.match(out,/192\.168\.x\.x/);assert.doesNotMatch(out,/192\.168\.10\.25/);});
test("eml parse splits body",()=>{const r=L.parseEml(HEADERS+"\n\nBody text here");assert.equal(r.subject,"Hello");assert.match(r.body,/Body text/);});
test("report is redacted and includes hops",()=>{const rep=L.buildReport(HEADERS);assert.match(rep,/Total transit: 120s/);assert.match(rep,/SPF: pass/);});
