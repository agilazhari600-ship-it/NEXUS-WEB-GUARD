const $=id=>document.getElementById(id);let report=[],timer;
function toast(s){const t=$("toast");t.textContent=s;t.classList.add("show");clearTimeout(timer);timer=setTimeout(()=>t.classList.remove("show"),2600)}
function add(title,severity,detail,fix){report.push({title,severity,detail,fix});}
function render(){
 $("total").textContent=report.filter(x=>x.severity!=="PASS").length;
 $("high").textContent=report.filter(x=>x.severity==="HIGH").length;
 $("medium").textContent=report.filter(x=>x.severity==="MEDIUM").length;
 $("passed").textContent=report.filter(x=>x.severity==="PASS").length;
 $("findings").innerHTML=report.length?report.map(x=>`<article class="finding ${x.severity==="HIGH"?"high":x.severity==="PASS"?"pass":""}"><span class="pill ${x.severity==="HIGH"?"high":x.severity==="PASS"?"pass":""}">${x.severity}</span><h3>${esc(x.title)}</h3><p>${esc(x.detail)}</p><p><b>Rekomendasi:</b> ${esc(x.fix)}</p></article>`).join(""):'<div class="empty">Tidak ada hasil.</div>';
}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function headerAudit(h){
 report=[];
 const checks=[
 ["content-security-policy","Content-Security-Policy","MEDIUM","Tambahkan CSP yang membatasi sumber script, style, image, dan koneksi sesuai kebutuhan aplikasi."],
 ["strict-transport-security","Strict-Transport-Security","MEDIUM","Aktifkan HSTS setelah HTTPS dipastikan aktif di seluruh subdomain yang relevan."],
 ["x-content-type-options","X-Content-Type-Options","LOW","Atur nilai nosniff."],
 ["referrer-policy","Referrer-Policy","LOW","Pilih kebijakan referrer yang membatasi kebocoran URL, misalnya strict-origin-when-cross-origin."],
 ["permissions-policy","Permissions-Policy","LOW","Batasi fitur browser seperti kamera, mikrofon, dan geolokasi sesuai kebutuhan."],
 ["x-frame-options","X-Frame-Options / frame-ancestors","MEDIUM","Atur frame-ancestors pada CSP atau X-Frame-Options untuk mengurangi risiko clickjacking."]
 ];
 for(const [key,name,sev,fix] of checks){
  const found=h.toLowerCase().includes(key)||(key==="x-frame-options"&&h.toLowerCase().includes("frame-ancestors"));
  add(name,found?"PASS":sev,found?"Header terdeteksi pada teks yang diberikan. Periksa kembali nilai dan cakupannya.":"Header tidak ditemukan pada teks yang diberikan.",found?"Pastikan nilai sesuai arsitektur aplikasi.":fix);
 }
 const cookies=h.split(/\r?\n/).filter(x=>/^set-cookie:/i.test(x));
 if(cookies.length){
  for(const c of cookies){
   const missing=["secure","httponly","samesite"].filter(flag=>!new RegExp("(?:^|;\\s*)"+flag+"(?:=|;|$)","i").test(c));
   add("Atribut cookie",missing.length?"MEDIUM":"PASS",missing.length?"Atribut yang tidak terlihat: "+missing.join(", "):"Atribut dasar cookie terdeteksi.", "Evaluasi Secure, HttpOnly, dan SameSite untuk cookie sesi. Jangan membagikan nilai cookie; hapus bagian nilai sebelum audit.");
  }
 } else add("Atribut cookie","LOW","Tidak ada Set-Cookie pada input. Pemeriksaan cookie belum dapat disimpulkan.","Periksa atribut cookie sesi di konfigurasi server tanpa membagikan nilai cookie.");
 render();
}
$("audit").addEventListener("click",()=>{const h=$("headers").value.trim();if(!h){toast("Tempel response header terlebih dahulu.");return}headerAudit(h);$("status").textContent="Audit manual selesai.";toast("Audit header selesai.");});
$("scan").addEventListener("click",async()=>{
 let u;try{u=new URL($("target").value.trim());if(!["https:","http:"].includes(u.protocol))throw 0}catch(e){toast("Masukkan URL http:// atau https:// yang valid.");return}
 if(!confirm("Pastikan website ini milikmu atau kamu memiliki izin untuk memeriksanya. Lanjutkan pemeriksaan pasif?"))return;
 const btn=$("scan");btn.disabled=true;$("bar").style.width="15%";$("status").textContent="Memeriksa koneksi dan header yang dapat dibaca...";
 report=[];
 add("Penggunaan HTTPS",u.protocol==="https:"?"PASS":"HIGH",u.protocol==="https:"?"URL menggunakan HTTPS.":"URL menggunakan HTTP biasa; koneksi dapat tidak terenkripsi.","Gunakan HTTPS dengan sertifikat TLS valid dan alihkan HTTP ke HTTPS.");
 $("bar").style.width="35%";
 try{
  const controller=new AbortController();const timeout=setTimeout(()=>controller.abort(),9000);
  const res=await fetch(u.href,{method:"GET",mode:"cors",credentials:"omit",redirect:"follow",signal:controller.signal,headers:{"Accept":"text/html"}});
  clearTimeout(timeout);
  const headers={};res.headers.forEach((v,k)=>headers[k.toLowerCase()]=v);
  const raw=Object.entries(headers).map(([k,v])=>`${k}: ${v}`).join("\n");
  $("bar").style.width="75%";
  const checks=[
   ["content-security-policy","Content-Security-Policy","MEDIUM","Tambahkan CSP yang ketat dan sesuaikan dengan aset aplikasi."],
   ["strict-transport-security","Strict-Transport-Security","MEDIUM","Aktifkan HSTS setelah HTTPS siap."],
   ["x-content-type-options","X-Content-Type-Options","LOW","Atur nosniff."],
   ["referrer-policy","Referrer-Policy","LOW","Atur Referrer-Policy yang sesuai."],
   ["permissions-policy","Permissions-Policy","LOW","Batasi fitur browser yang tidak digunakan."]
  ];
  for(const [key,name,sev,fix] of checks)add(name,headers[key]?"PASS":sev,headers[key]?"Header terlihat pada response.":"Header tidak terlihat. Bisa jadi tidak disetel atau browser tidak mengeksposnya.",fix);
  add("HTTP response",res.ok?"PASS":"MEDIUM",`Server merespons dengan status ${res.status}.`,"Periksa status response dan pastikan halaman publik memang seharusnya dapat diakses.");
  if(!headers["x-frame-options"]&&!(headers["content-security-policy"]||"").includes("frame-ancestors"))add("Perlindungan framing","MEDIUM","Tidak terlihat X-Frame-Options atau CSP frame-ancestors.","Atur frame-ancestors atau X-Frame-Options sesuai kebutuhan embedding.");
  $("status").textContent="Pemeriksaan selesai. Hasil terbatas pada header yang dapat dibaca browser.";
 }catch(err){
  add("Pemeriksaan header lintas-origin","UNKNOWN","Browser tidak dapat membaca response. Penyebab umum: CORS, jaringan, sertifikat, atau kebijakan server. Ini bukan bukti bahwa website rentan.","Jalankan audit manual menggunakan response header dari server milikmu. Jangan mengaktifkan proxy atau melewati kontrol keamanan.");
  $("status").textContent="Akses dibatasi browser. Gunakan audit header manual.";
 }
 $("bar").style.width="100%";render();btn.disabled=false;
});
$("export").addEventListener("click",()=>{if(!report.length){toast("Belum ada laporan untuk diekspor.");return}const data={tool:"NEXUS WEB GUARD",createdAt:new Date().toISOString(),target:$("target").value||"manual header audit",notice:"Passive configuration review only; not a penetration test.",findings:report};const blob=new Blob([JSON.stringify(data,null,2)],{type:"application/json"});const a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download="nexus-security-report.json";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);toast("Laporan JSON diekspor.");});
