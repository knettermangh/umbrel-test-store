
import * as bip39 from "bip39";
import QRCode from "qrcode";
import { BrowserMultiFormatReader } from "@zxing/browser";
import { URDecoder } from "@ngraveio/bc-ur";
import { CryptoPSBT } from "@keystonehq/bc-ur-registry";
import { Buffer } from "buffer";

export function setupWalletFeatures({bitcoin,bip32,network,toast,getUnsignedPsbt,setSignedPsbt}){
 let generatorWallet=null,receiveIndex=0,reader=null,controls=null,decoder=null,scanTarget=null,animationTimer=null,encoder=null,frameNumber=0,receivedUrParts=new Set();
 const $=id=>document.getElementById(id);
 function stopAnimation(){if(animationTimer){clearTimeout(animationTimer);animationTimer=null;}encoder=null;}
 function showStaticQr(text,title){
  stopAnimation();$("qr-next-frame").classList.add("hidden");$("qr-play-frame").classList.add("hidden");$("qr-title").textContent=title;$("qr-frame-counter").textContent="Single QR code";$("qr-frame-text").textContent=text;
  return QRCode.toCanvas($("qr-canvas"),text,{width:440,margin:2,errorCorrectionLevel:"M"}).then(()=>$("qr-modal").classList.remove("hidden"));
 }
 function closeQr(){stopAnimation();$("qr-modal").classList.add("hidden");}
 async function showPsbtQr(base64,title){
  const raw=Buffer.from(base64,"base64");if(!raw.length||raw.length>20*1024*1024)throw new Error("PSBT is empty or exceeds 20 MB.");
  const item=new CryptoPSBT(raw);
  if(raw.length<=450){
   const singlePart=item.toUREncoder(raw.length+10).nextPart();
   if(typeof singlePart!=="string"||!singlePart.startsWith("ur:crypto-psbt/"))throw new Error("Could not encode the PSBT as a valid single-part crypto-psbt UR.");
   await showStaticQr(singlePart,title);return;
  }
  stopAnimation();encoder=item.toUREncoder(100);frameNumber=0;
  $("qr-title").textContent=title;$("qr-modal").classList.remove("hidden");$("qr-next-frame").classList.remove("hidden");$("qr-play-frame").classList.remove("hidden");$("qr-play-frame").textContent="Pause";
  const draw=async()=>{const part=encoder.nextPart();if(typeof part!=="string"||!part.startsWith("ur:crypto-psbt/"))throw new Error("QR encoder did not return a valid crypto-psbt UR string.");frameNumber++;await QRCode.toCanvas($("qr-canvas"),part,{width:440,margin:2,errorCorrectionLevel:"M"});$("qr-frame-counter").textContent="Animated crypto-psbt QR · frame "+frameNumber+" · keep scanning until the receiving app confirms completion";$("qr-frame-text").textContent=part;};
  const scheduleNext=()=>{animationTimer=setTimeout(async()=>{try{await draw();if(encoder)scheduleNext();}catch(e){stopAnimation();toast(e.message);}},300);};
  await draw();scheduleNext();$("qr-next-frame").onclick=()=>draw().catch(e=>toast(e.message));
  $("qr-play-frame").onclick=()=>{if(animationTimer){clearTimeout(animationTimer);animationTimer=null;$("qr-play-frame").textContent="Play";}else{scheduleNext();$("qr-play-frame").textContent="Pause";}};
 }
 function stopScanner(){try{controls?.stop();}catch{}try{reader?.reset();}catch{}const video=$("qr-video");if(video.srcObject){video.srcObject.getTracks().forEach(t=>t.stop());video.srcObject=null;}controls=null;reader=null;decoder=null;$("qr-scanner-modal").classList.add("hidden");}
 function combinedWallet(text){const d=JSON.parse(text);if(d.type!=="knettermans-watch-only"||d.version!==1||d.derivation!=="m/84'/0'/0'")throw new Error("Unrecognised Knettermans wallet QR.");if(typeof d.xpub!=="string"||!d.xpub.startsWith("xpub")||d.xpub.length<100)throw new Error("Invalid account xpub in QR.");if(typeof d.fingerprint!=="string"||!/^[0-9a-f]{8}$/i.test(d.fingerprint))throw new Error("Invalid master fingerprint in QR.");$("xpub").value=d.xpub;$("fingerprint").value=d.fingerprint.toLowerCase();}
 function scanned(text){
  const v=String(text||"").trim();
  if(/^ur:crypto-psbt\//i.test(v)){
   if(scanTarget!=="signed")throw new Error("This is a PSBT QR. Use the signed-PSBT scanner.");
   if(!decoder)decoder=new URDecoder();
   const part=v.toLowerCase();
   if(receivedUrParts.has(part)){$("qr-scanner-status").textContent="Repeated QR frame ignored · unique frames: "+receivedUrParts.size;return;}
   receivedUrParts.add(part);decoder.receivePart(part);
   if(decoder.isComplete()&&!decoder.isSuccess())throw new Error("Invalid animated PSBT QR: "+String(decoder.resultError?.()||"decode error"));
   $("qr-scanner-status").textContent="Receiving crypto-psbt fragments · "+Math.round((decoder.getProgress?.()||0)*100)+"% complete";
   if(decoder.isSuccess()){const ur=decoder.resultUR();if(ur.type!=="crypto-psbt")throw new Error("Expected crypto-psbt QR.");const psbt=Buffer.from(CryptoPSBT.fromCBOR(ur.cbor).getPSBT());if(!psbt.length||psbt.length>20*1024*1024)throw new Error("Decoded PSBT is empty or exceeds 20 MB.");setSignedPsbt(psbt.toString("base64"));stopScanner();toast("Signed PSBT received. Review it before validation.");}
   return;
  }
  if(scanTarget==="signed"){if(v.startsWith("cHNidP")){setSignedPsbt(v);stopScanner();toast("PSBT QR received. Review it before validation.");return;}throw new Error("This QR does not contain a PSBT.");}
  if(scanTarget==="recipient"){const a=v.replace(/^bitcoin:/i,"").split("?")[0];if(!/^(bc1|[13])[a-zA-HJ-NP-Z0-9]{20,}$/i.test(a))throw new Error("This QR does not look like a mainnet Bitcoin address.");$("recipient").value=a;stopScanner();toast("Recipient address scanned. Verify it carefully.");return;}
  if(scanTarget==="combined"){combinedWallet(v);stopScanner();toast("Public wallet details scanned. Review them before importing.");return;}
  if(scanTarget==="xpub"){if(!v.startsWith("xpub")||v.length<100)throw new Error("This QR does not look like an account xpub.");$("xpub").value=v;stopScanner();toast("Account xpub scanned.");return;}
  if(scanTarget==="fingerprint"){if(!/^[0-9a-f]{8}$/i.test(v))throw new Error("Fingerprint QR must contain exactly 8 hexadecimal characters.");$("fingerprint").value=v.toLowerCase();stopScanner();toast("Master fingerprint scanned.");return;}
 }
 async function startScanner(target){
  scanTarget=target;decoder=new URDecoder();receivedUrParts=new Set();$("qr-scanner-status").textContent="Allow camera access to scan a QR code.";$("qr-scanner-modal").classList.remove("hidden");
  if(!window.isSecureContext||!navigator.mediaDevices?.getUserMedia){$("qr-scanner-status").textContent="Camera scanning requires HTTPS and browser camera permission. You can scan an image file below.";return;}
  try{reader=new BrowserMultiFormatReader();controls=await reader.decodeFromVideoDevice(undefined,$("qr-video"),result=>{if(result){try{scanned(result.getText());}catch(e){$("qr-scanner-status").textContent=e.message;}}});$("qr-scanner-status").textContent="Camera active. Point it at a QR code.";}
  catch(e){$("qr-scanner-status").textContent="Could not start camera: "+e.message;}
 }
 async function scanImage(file){
  if(!file)return;
  try{if(!reader)reader=new BrowserMultiFormatReader();const url=URL.createObjectURL(file);try{const result=await reader.decodeFromImageUrl(url);scanned(result.getText());}finally{URL.revokeObjectURL(url);$("qr-image-file").value="";}}
  catch(e){$("qr-scanner-status").textContent="Could not read QR image: "+e.message;}
 }
 function generatorAddress(i){const account=bip32.fromBase58(generatorWallet.xpub,network),child=account.derive(0).derive(i);return bitcoin.payments.p2wpkh({pubkey:child.publicKey,network}).address;}
 function renderGenerator(){if(!generatorWallet)return;$("gen-first-address").textContent=generatorWallet.first;$("gen-address-index").textContent=String(receiveIndex);$("gen-next-address").textContent=generatorAddress(receiveIndex);$("gen-xpub").textContent=generatorWallet.xpub;$("gen-fingerprint").textContent=generatorWallet.fingerprint;$("gen-results").classList.remove("hidden");}
 function deriveGenerator(){
  const phrase=$("gen-mnemonic").value.trim().toLowerCase().replace(/\s+/g," ");
  const wordCount=phrase?phrase.split(" ").length:0;
  if(!bip39.validateMnemonic(phrase,bip39.wordlists.english))throw new Error("Enter a valid BIP39 English recovery phrase containing 12, 15, 18, 21 or 24 words, with a correct checksum.");
  $("gen-word-count").value=String(wordCount);
  updateGeneratorLengthLabel();
  const seed=bip39.mnemonicToSeedSync(phrase,$("gen-passphrase").value),root=bip32.fromSeed(seed,network),account=root.derivePath("m/84'/0'/0'");
  const first=bitcoin.payments.p2wpkh({pubkey:account.derive(0).derive(0).publicKey,network}).address;
  generatorWallet={xpub:account.neutered().toBase58(),fingerprint:Buffer.from(root.fingerprint).toString("hex"),first};receiveIndex=0;seed.fill(0);if(root.privateKey)root.privateKey.fill(0);if(account.privateKey)account.privateKey.fill(0);renderGenerator();
  $("gen-status").textContent="Wallet derived locally in this browser. The recovery phrase and passphrase are not sent to Knatum.";
 }
 async function copy(value,label,sensitive=false){
  if(!value)return toast("Nothing to copy.");
  try{if(navigator.clipboard?.writeText)await navigator.clipboard.writeText(value);else{const t=document.createElement("textarea");t.value=value;document.body.appendChild(t);t.select();document.execCommand("copy");t.remove();}toast(label+" copied.");if(sensitive&&navigator.clipboard?.readText)setTimeout(async()=>{try{if(await navigator.clipboard.readText()===value)await navigator.clipboard.writeText("");}catch{}},60000);}
  catch(e){toast("Clipboard access failed: "+e.message);}
 }
 function updateGeneratorLengthLabel(){
  const count=Number($("gen-word-count").value);
  $("generate-wallet").textContent="Generate "+count+"-word wallet";
 }
 function setupGenerator(){
  const words=bip39.wordlists.english;
  const entropyBytesByWordCount={12:16,15:20,18:24,21:28,24:32};
  updateGeneratorLengthLabel();
  $("gen-word-count").addEventListener("change",updateGeneratorLengthLabel);
  $("generate-wallet").addEventListener("click",()=>{try{const byteLength=entropyBytesByWordCount[Number($("gen-word-count").value)];if(!byteLength)throw new Error("Choose a supported BIP39 word count.");const entropy=crypto.getRandomValues(new Uint8Array(byteLength));const phrase=bip39.entropyToMnemonic(Buffer.from(entropy).toString("hex"),words);entropy.fill(0);$("gen-mnemonic").value=phrase;deriveGenerator();}catch(e){$("gen-status").textContent=e.message;}});
  $("derive-wallet").addEventListener("click",()=>{try{deriveGenerator();}catch(e){$("gen-status").textContent=e.message;}});
  $("clear-generator").addEventListener("click",()=>{$("gen-mnemonic").value="";$("gen-passphrase").value="";generatorWallet=null;receiveIndex=0;$("gen-results").classList.add("hidden");$("gen-suggestions").innerHTML="";$("gen-status").textContent="Wallet data cleared from the page.";});
  $("gen-next-address-button").addEventListener("click",()=>{if(generatorWallet){receiveIndex++;renderGenerator();showStaticQr(generatorAddress(receiveIndex),"Receive address #"+receiveIndex).catch(e=>toast(e.message));}});
  $("gen-copy-phrase").addEventListener("click",()=>copy($("gen-mnemonic").value.trim(),"Recovery phrase",true));
  $("gen-copy-first-address").addEventListener("click",()=>copy(generatorWallet?.first,"First receiving address"));
  $("gen-copy-address").addEventListener("click",()=>copy(generatorWallet?generatorAddress(receiveIndex):"","Receiving address"));
  $("gen-copy-xpub").addEventListener("click",()=>copy(generatorWallet?.xpub,"Account xpub"));
  $("gen-copy-fingerprint").addEventListener("click",()=>copy(generatorWallet?.fingerprint,"Master fingerprint"));
  $("gen-qr-first-address").addEventListener("click",()=>generatorWallet&&showStaticQr(generatorWallet.first,"First receiving address QR").catch(e=>toast(e.message)));
  $("gen-qr-address").addEventListener("click",()=>generatorWallet&&showStaticQr(generatorAddress(receiveIndex),"Current receiving address QR").catch(e=>toast(e.message)));
  $("gen-qr-xpub").addEventListener("click",()=>generatorWallet&&showStaticQr(generatorWallet.xpub,"Account xpub QR").catch(e=>toast(e.message)));
  $("gen-qr-fingerprint").addEventListener("click",()=>generatorWallet&&showStaticQr(generatorWallet.fingerprint,"Master fingerprint QR").catch(e=>toast(e.message)));
  $("gen-qr-combined").addEventListener("click",()=>{if(!generatorWallet)return;const data={type:"knettermans-watch-only",version:1,xpub:generatorWallet.xpub,fingerprint:generatorWallet.fingerprint,derivation:"m/84'/0'/0'"};showStaticQr(JSON.stringify(data),"Watch-only wallet import QR").catch(e=>toast(e.message));});
  $("gen-mnemonic").addEventListener("input",()=>{const value=$("gen-mnemonic").value,word=value.split(/\s+/).pop().toLowerCase(),box=$("gen-suggestions");box.innerHTML="";if(word.length<2)return;words.filter(w=>w.startsWith(word)).slice(0,8).forEach(w=>{const b=document.createElement("button");b.type="button";b.className="suggestion";b.textContent=w;b.addEventListener("click",()=>{$("gen-mnemonic").value=value.slice(0,value.length-word.length)+w+" ";box.innerHTML="";$("gen-mnemonic").focus();});box.appendChild(b);});});
  window.addEventListener("pagehide",()=>{$("gen-mnemonic").value="";$("gen-passphrase").value="";generatorWallet=null;});
 }
 $("close-qr").addEventListener("click",closeQr);
 $("close-qr-scanner").addEventListener("click",stopScanner);
 $("scan-recipient-qr").addEventListener("click",()=>startScanner("recipient"));
 $("scan-xpub-qr").addEventListener("click",()=>startScanner("xpub"));
 $("scan-fingerprint-qr").addEventListener("click",()=>startScanner("fingerprint"));
 $("scan-combined-qr").addEventListener("click",()=>startScanner("combined"));
 $("scan-signed-qr").addEventListener("click",()=>startScanner("signed"));
 $("qr-image-file").addEventListener("change",e=>scanImage(e.target.files?.[0]));
 $("show-unsigned-qr").addEventListener("click",()=>{const psbt=getUnsignedPsbt();if(!psbt)return toast("Create an unsigned PSBT first.");showPsbtQr(Buffer.from(psbt).toString("base64"),"Unsigned PSBT QR").catch(e=>toast(e.message));});
 $("show-public-wallet-qr").addEventListener("click",()=>{const xpub=$("xpub").value.trim(),fingerprint=$("fingerprint").value.trim().toLowerCase();if(!xpub||! /^[0-9a-f]{8}$/.test(fingerprint))return toast("Enter an account xpub and 8-character fingerprint first.");showStaticQr(JSON.stringify({type:"knettermans-watch-only",version:1,xpub,fingerprint,derivation:"m/84'/0'/0'"}),"Watch-only wallet import QR").catch(e=>toast(e.message));});
 $("show-xpub-qr").addEventListener("click",()=>{const v=$("xpub").value.trim();if(v)showStaticQr(v,"Account xpub QR").catch(e=>toast(e.message));else toast("Enter an account xpub first.");});
 $("show-fingerprint-qr").addEventListener("click",()=>{const v=$("fingerprint").value.trim();if(/^[0-9a-f]{8}$/i.test(v))showStaticQr(v.toLowerCase(),"Master fingerprint QR").catch(e=>toast(e.message));else toast("Enter an 8-character fingerprint first.");});
 $("qr-next-frame").addEventListener("click",()=>{});$("qr-play-frame").addEventListener("click",()=>{});
 $("qr-image-file").value="";
 setupGenerator();
 window.KnatumQr={showStaticQr,showPsbtQr};
}
