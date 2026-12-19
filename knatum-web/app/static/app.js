// Install the browser Buffer global before wallet/crypto dependencies are evaluated.
import "./buffer-polyfill.js";
import * as bitcoin from "bitcoinjs-lib";
import { BIP32Factory } from "bip32";
import * as ecc from "@bitcoin-js/tiny-secp256k1-asmjs";
import { Buffer } from "buffer";
import { setupWalletFeatures } from "./wallet-features.js";


// Umbrel serves this app on the same port over HTTPS. Upgrade only the wallet
// workspace when it is opened from an insecure HTTP context. Keep the Knots
// dashboard and all other routes unchanged, and preserve the wallet tab/hash.
const isWalletWorkspace = window.location.pathname === "/wallet" || window.location.pathname === "/wallet/";
if (window.location.protocol === "http:" && window.isSecureContext === false && isWalletWorkspace) {
  const secureUrl = new URL(window.location.href);
  secureUrl.protocol = "https:";
  window.location.replace(secureUrl.href);
}

globalThis.Buffer = Buffer;
bitcoin.initEccLib(ecc);
const bip32 = BIP32Factory(ecc);
const network = bitcoin.networks.bitcoin;
const $ = (id) => document.getElementById(id);
let account = null;
let scanData = null;
let walletProfiles = [];
let savedRecipients = [];
let signedRaw = null;
let reviewedTxid = null;
let unsignedBinary = null;

function toast(message){const el=$("toast");el.textContent=message;el.classList.add("show");setTimeout(()=>el.classList.remove("show"),3500);}
function setStatus(message){$("app-status").textContent=message;}
function satsFromXbt(value){const s=String(value).trim();if(!/^\d+(\.\d{1,8})?$/.test(s))throw new Error("Enter an XBT amount with up to 8 decimals.");const parts=s.split(".");return Number(parts[0])*100000000+Number((parts[1]||"").padEnd(8,"0"));}
function xbtFromSats(value){return (Number(value)/100000000).toFixed(8);}
function fingerprintBytes(value){if(!/^[0-9a-fA-F]{8}$/.test(value))throw new Error("Fingerprint must be 8 hexadecimal characters.");return Buffer.from(value,"hex");}
function derive(branch,index){const child=account.derive(branch).derive(index);const payment=bitcoin.payments.p2wpkh({pubkey:child.publicKey,network});return {branch,index,address:payment.address,script:payment.output,pubkey:child.publicKey,path:"m/84'/0'/0'/"+branch+"/"+index};}
async function postJson(url,body){const response=await fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});const data=await response.json();if(!response.ok)throw new Error(data.detail||"Request failed");return data;}
async function getNodeStatus(){
 try{
  const r=await fetch("/knatum-api/node/status",{signal:AbortSignal.timeout(10000)});
  const d=await r.json();
  if(!r.ok)throw new Error(d.detail||"Node unavailable");
  const syncing=Boolean(d.chain.initialblockdownload)||Number(d.chain.verificationprogress||0)<0.9999;
  $("node-dot").className="dot online";
  $("node-label").textContent=syncing?"Knots synchronizing":"Knots synchronized";
  return d.chain.blocks;
 }catch(e){
  $("node-dot").className="dot offline";
  $("node-label").textContent="Knots not connected";
  return 0;
 }
}
function readLocalArray(key){try{const value=JSON.parse(localStorage.getItem(key)||"[]");return Array.isArray(value)?value:[];}catch{return [];}}
function writeLocalArray(key,value){try{localStorage.setItem(key,JSON.stringify(value));}catch{toast("Browser storage is unavailable; this item was not saved.");}}
function refreshWalletProfiles(){const select=$("wallet-profile-select");if(!select)return;const selected=select.value;select.innerHTML='<option value="">Select a saved wallet…</option>';walletProfiles.forEach(profile=>{const option=document.createElement("option");option.value=profile.id;option.textContent=profile.label;select.append(option);});if(walletProfiles.some(p=>p.id===selected))select.value=selected;}
function persistWalletProfile(showToast=true){const xpub=$("xpub").value.trim(),fp=$("fingerprint").value.trim().toLowerCase();if(!xpub||!fp){if(showToast)toast("Enter the account xpub and fingerprint before saving.");return false;}fingerprintBytes(fp);const key=bip32.fromBase58(xpub,network);if(!key.isNeutered()||key.depth!==3||key.index!==0x80000000)throw new Error("Expected a public BIP84 account xpub at m/84'/0'/0'.");const id=fp+":"+xpub,label=$("wallet-profile-name").value.trim()||("XBT wallet "+(walletProfiles.length+1));const item={id,label,xpub,fingerprint:fp};const index=walletProfiles.findIndex(p=>p.id===id);if(index>=0)walletProfiles[index]=item;else walletProfiles.push(item);writeLocalArray("knatum-wallet-profiles",walletProfiles);refreshWalletProfiles();$("wallet-profile-select").value=id;if(showToast)toast("Watch-only wallet profile saved in this browser.");return true;}
function selectWalletProfile(){const profile=walletProfiles.find(p=>p.id===$("wallet-profile-select").value);if(!profile)return;clearWallet();$("xpub").value=profile.xpub;$("fingerprint").value=profile.fingerprint;$("wallet-profile-name").value=profile.label;account=bip32.fromBase58(profile.xpub,network);toast("Loaded saved public wallet profile. Scan or refresh to update it.");}
function deleteWalletProfile(){const id=$("wallet-profile-select").value;if(!id)return toast("Select a saved wallet profile first.");walletProfiles=walletProfiles.filter(p=>p.id!==id);writeLocalArray("knatum-wallet-profiles",walletProfiles);refreshWalletProfiles();$("wallet-profile-name").value="";toast("Saved browser profile deleted. The Knots descriptor wallet and blockchain data were not deleted.");}
function refreshSavedRecipients(){const select=$("saved-recipient");if(!select)return;const selected=select.value;select.innerHTML='<option value="">Choose a saved recipient…</option>';savedRecipients.forEach((item,i)=>{const option=document.createElement("option");option.value=String(i);option.textContent=item.label;select.append(option);});if(savedRecipients.length&&selected)select.value=selected;}
function saveRecipient(){const address=$("recipient").value.trim();if(!address)return toast("Enter a recipient address first.");bitcoin.address.toOutputScript(address,network);const label=window.prompt("Name this recipient",address.slice(0,12)+"…");if(label===null)return;savedRecipients=savedRecipients.filter(item=>item.address!==address);savedRecipients.push({label:label.trim()||address,address});writeLocalArray("knatum-saved-recipients",savedRecipients);refreshSavedRecipients();toast("Recipient saved in this browser.");}
async function detectFingerprintFromReferencePsbt(file){const xpub=$("xpub").value.trim();if(!xpub)throw new Error("Enter the account xpub before detecting its fingerprint.");const publicAccount=bip32.fromBase58(xpub,network);if(!publicAccount.isNeutered())throw new Error("Use a public account xpub.");const bytes=new Uint8Array(await file.arrayBuffer());let psbt;if(bytes.length>=5&&bytes[0]===0x70&&bytes[1]===0x73&&bytes[2]===0x62&&bytes[3]===0x74&&bytes[4]===0xff)psbt=bitcoin.Psbt.fromBuffer(Buffer.from(bytes),{network});else{const encoded=new TextDecoder().decode(bytes).trim().replace(/\s+/g,"");if(!encoded.startsWith("cHNidP"))throw new Error("Reference file is not a binary or Base64 PSBT.");psbt=bitcoin.Psbt.fromBase64(encoded,{network});}const matches=new Set();for(const scope of [...psbt.data.inputs,...psbt.data.outputs]){for(const derivation of scope.bip32Derivation||[]){const path=derivation.path.match(/^m\/84'\/0'\/0'\/(0|1)\/(\d+)$/);if(!path)continue;const child=publicAccount.derive(Number(path[1])).derive(Number(path[2]));if(child.publicKey.equals(derivation.pubkey))matches.add(derivation.masterFingerprint.toString("hex"));}}if(matches.size!==1)throw new Error(matches.size?"Reference PSBT contains multiple matching fingerprints.":"No derivation in this PSBT matches the entered account xpub.");$("fingerprint").value=[...matches][0];persistWalletProfile(false);toast("Master fingerprint verified against the account xpub.");}
function generatedReceiveIndexes(walletName){return readLocalArray("knatum-receive-"+walletName).map(Number).filter(n=>Number.isInteger(n)&&n>=0&&n<5000);}
function generateNextReceiveAddress(){if(!scanData||!account)throw new Error("Scan a wallet before generating a receive address.");const index=Number(scanData.next_receive_index);if(!Number.isInteger(index)||index<0||index>=5000)throw new Error("The imported receive descriptor range has been reached.");const address=derive(0,index).address;const indexes=generatedReceiveIndexes(scanData.wallet_name);if(!indexes.includes(index)){indexes.push(index);indexes.sort((a,b)=>a-b);writeLocalArray("knatum-receive-"+scanData.wallet_name,indexes);}scanData.generated_receive_indexes=indexes;scanData.next_receive_index=index+1;renderWallet();window.KnatumQr?.showStaticQr(address,"Generated receive address #"+index);toast("Generated and saved receive address #"+index+" in this browser.");}
function restoreAndroidReceiveIndex(){
 if(!scanData)throw new Error("Scan the watch-only wallet before restoring its Android index.");
 const restored=Number($("android-next-receive-index").value);
 if(!Number.isInteger(restored)||restored<0||restored>=5000)throw new Error("Enter an Android next receive index from 0 to 4999.");
 const next=Math.max(Number(scanData.next_receive_index||0),restored);
 const usedPaths=new Set((scanData.used_addresses||[]).filter(a=>Number(a.branch)===0).map(a=>Number(a.index)));
 const generated=new Set(scanData.generated_receive_indexes||[]);
 for(let index=0;index<restored;index++)if(!usedPaths.has(index))generated.add(index);
 scanData.generated_receive_indexes=[...generated].sort((a,b)=>a-b);
 scanData.next_receive_index=next;
 writeLocalArray("knatum-receive-"+scanData.wallet_name,scanData.generated_receive_indexes);
 renderWallet();
 toast("Android receive index restored. The next browser address is #"+next+".");
}
async function unlockReservedUtxos(){if(!scanData)throw new Error("Scan a wallet first.");const result=await postJson("/knatum-api/wallet/unlock",{account_xpub:$("xpub").value.trim(),fingerprint:scanData.fp});if(!result.unlocked)throw new Error("Knots did not release the reserved outputs.");toast("All reserved UTXOs for this watch-only wallet were unlocked.");}
function scrollWorkspaceToTop(){const reset=()=>{window.scrollTo({top:0,left:0,behavior:"instant"});document.documentElement.scrollTop=0;document.body.scrollTop=0;};reset();requestAnimationFrame(()=>requestAnimationFrame(reset));}
function activateTab(tabId){if(!tabId||!$(tabId)||!$(tabId).classList.contains("panel"))return;document.querySelectorAll(".tab").forEach(link=>{const active=link.dataset.tab===tabId;link.classList.toggle("active",active);if(active)link.setAttribute("aria-current","page");else link.removeAttribute("aria-current");});document.querySelectorAll(".panel").forEach(panel=>panel.classList.toggle("active",panel.id===tabId));}
function setupTabs(){
 history.scrollRestoration="manual";
 // Keep navigation as real same-origin anchors. Let the browser update the URL
 // and hash, then synchronize the visible panel from that URL. This avoids
 // click-handler interception desynchronizing the header shortcuts and tabs.
 const activateFromLocation=()=>{
  const id=location.hash.slice(1);
  activateTab(id&&$(id)?.classList.contains("panel")?id:"watch");
  scrollWorkspaceToTop();
 };
 window.addEventListener("hashchange",activateFromLocation);
 window.addEventListener("popstate",activateFromLocation);
 window.addEventListener("pageshow",scrollWorkspaceToTop);
 const datumFrame=document.querySelector("#datum iframe");
 if(datumFrame){
  let observedDatumDocument=null;
  const resetDatumFrame=()=>{
   try{
    const frameWindow=datumFrame.contentWindow,doc=frameWindow.document;
    frameWindow.history.scrollRestoration="manual";frameWindow.scrollTo(0,0);
    if(!doc.body||doc===observedDatumDocument)return;
    const correctMinerEndpoint=()=>{
     const walker=doc.createTreeWalker(doc.body,frameWindow.NodeFilter.SHOW_TEXT);
     let node;
     while((node=walker.nextNode())){
      const current=node.nodeValue||"";
      const corrected=current.replace(/(stratum\+tcp:\/\/[A-Za-z0-9.-]+):\d+\b/gi,"$1:24338");
      if(corrected!==current)node.nodeValue=corrected;
     }
    };
    correctMinerEndpoint();
    const observer=new frameWindow.MutationObserver(correctMinerEndpoint);
    observer.observe(doc.body,{childList:true,subtree:true,characterData:true});
    observedDatumDocument=doc;
   }catch{}
  };
  datumFrame.addEventListener("load",resetDatumFrame);
  if(datumFrame.contentDocument?.readyState==="complete")resetDatumFrame();
 }
 activateFromLocation();
}
function renderWallet(){
 const used=(scanData.used_addresses||[]).map(item=>({...derive(item.branch,item.index),...item,kind:"used"}));
 const generated=(scanData.generated_receive_indexes||[]).map(index=>({...derive(0,index),kind:"generated"}));
 const next=derive(0,scanData.next_receive_index);
 const list=$("addresses");list.innerHTML="";list.classList.remove("empty");
 const rowsByPath=new Map();used.forEach(item=>rowsByPath.set(item.branch+":"+item.index,item));generated.forEach(item=>{const key=item.branch+":"+item.index;if(!rowsByPath.has(key))rowsByPath.set(key,item);});rowsByPath.set(next.branch+":"+next.index,{...next,kind:"next"});const rows=[...rowsByPath.values()];rows.sort((a,b)=>a.branch-b.branch||a.index-b.index||({used:0,generated:1,next:2}[a.kind]-{used:0,generated:1,next:2}[b.kind]));
 rows.forEach(a=>{const row=document.createElement("div");row.className="address-row";const left=document.createElement("div");const label=a.kind==="next"?"next":a.kind==="generated"?"generated":"used";const small=document.createElement("small");small.textContent=(a.branch===0?"Receive":"Change")+" · index "+a.index+" · "+label;const code=document.createElement("code");code.textContent=a.address;left.append(small,code);const copy=document.createElement("button");copy.className="secondary";copy.textContent="Copy";copy.addEventListener("click",()=>navigator.clipboard.writeText(a.address).then(()=>toast("Address copied")));const qr=document.createElement("button");qr.className="secondary";qr.textContent="QR";qr.addEventListener("click",()=>window.KnatumQr?.showStaticQr(a.address,"Wallet address QR"));row.append(left,copy,qr);list.append(row);});
 $("generate-receive-address").disabled=false;$("restore-android-receive-index").disabled=false;$("unlock-wallet-utxos").disabled=false;
 const utxos=(scanData.unspents||[]).map(u=>{
  const branch=Number(u.branch),index=Number(u.index),derived=derive(branch,index);
  return {...u,txid:u.txid,vout:Number(u.vout),value:Number(u.value_sats),script:Buffer.from(u.script_pub_key||"","hex"),pubkey:derived.pubkey,branch,index,address:u.address,coinbase:Boolean(u.coinbase),mature:!u.coinbase||Number(u.confirmations)>=((Number(u.height)<979920)?6480:25920)};
 });
 scanData.utxos=utxos;
 const balances=scanData.balances||{};
 $("balance").textContent=String(balances.confirmed||"0.00000000")+" XBT";
 $("utxo-count").textContent=String(utxos.length);
 $("history-count").textContent=String((scanData.transactions||[]).length);
 const summary=$("wallet-summary");
 let extra=summary.querySelector(".wallet-extra-balances");
 if(!extra){extra=document.createElement("div");extra.className="wallet-extra-balances";summary.append(extra);}
 extra.innerHTML="";
 for(const [label,value] of [["Pending",balances.pending],["Immature",balances.immature]]){
  const cell=document.createElement("div"),small=document.createElement("small"),strong=document.createElement("strong");
  small.textContent=label+" balance";strong.textContent=String(value||"0.00000000")+" XBT";cell.append(small,strong);extra.append(cell);
 }
 summary.classList.remove("hidden");
 const historyBox=$("history");historyBox.innerHTML="";historyBox.classList.toggle("empty",!scanData.transactions?.length);
 if(!scanData.transactions?.length)historyBox.textContent="No wallet transactions returned by Knots.";
 const txs=[...(scanData.transactions||[])].sort((a,b)=>Number(b.blocktime||b.time||0)-Number(a.blocktime||a.time||0));
 for(const tx of txs){
  const row=document.createElement("div");row.className="history-row";
  const title=document.createElement("strong");title.textContent=(tx.category||"transaction").toUpperCase()+" · "+String(tx.amount??"0")+" XBT";
  const meta=document.createElement("small");const blockHeight=Number(tx.blockheight||tx.block_height||0);meta.textContent=(tx.confirmations>0?tx.confirmations+" confirmations":"Unconfirmed")+" · "+(tx.time?new Date(Number(tx.time)*1000).toLocaleString():"time unavailable")+(blockHeight?" · block "+blockHeight:"");
  const addr=document.createElement("small");addr.textContent=tx.address||"";addr.title=tx.address||"";
  const id=document.createElement("code");id.textContent=tx.txid||"";id.title=tx.txid||"";
  row.append(title,meta,addr,id);
  const actions=document.createElement("div");actions.className="inline-actions";
  if(tx.address){const copyAddress=document.createElement("button");copyAddress.className="secondary";copyAddress.textContent="Copy address";copyAddress.addEventListener("click",()=>navigator.clipboard.writeText(tx.address).then(()=>toast("Address copied")));actions.append(copyAddress);}
  if(tx.txid){const copyTxid=document.createElement("button");copyTxid.className="secondary";copyTxid.textContent="Copy TXID";copyTxid.addEventListener("click",()=>navigator.clipboard.writeText(tx.txid).then(()=>toast("TXID copied")));actions.append(copyTxid);}
  row.append(actions);historyBox.append(row);
 }
 const ul=$("utxos");ul.innerHTML="";ul.classList.toggle("empty",utxos.length===0);
 if(!utxos.length)ul.textContent="No unspent outputs found.";
 utxos.forEach((u,i)=>{
  const row=document.createElement("label");row.className="utxo-row";
  const cb=document.createElement("input");cb.type="checkbox";cb.className="utxo-select";cb.checked=false;cb.dataset.index=String(i);
  const info=document.createElement("span");info.className="utxo-info";const amount=document.createElement("strong"),meta=document.createElement("small");
  const txTime=scanData.transaction_times?.[u.txid]?.time;const when=txTime?new Date(Number(txTime)*1000).toLocaleString():"time unavailable";
  amount.textContent=xbtFromSats(u.value)+" XBT";meta.textContent=u.txid.slice(0,16)+"…:"+u.vout+" · "+u.confirmations+" confirmations · block "+u.height+" · "+when+" · "+(u.address||"")+(u.coinbase&&!u.mature?" · IMMATURE COINBASE":"");
  info.append(amount,meta);row.append(info,cb);ul.append(row);
 });
 $("create-psbt").disabled=!utxos.some(u=>u.spendable&&u.safe&&u.confirmations>0&&u.mature);
 setStatus("Android-style Knots descriptor wallet scan complete.");
}
async function scanWallet(){
 try{
  const xpub=$("xpub").value.trim(),fp=$("fingerprint").value.trim();
  if(!xpub||!fp)throw new Error("Enter the account xpub and master fingerprint.");
  fingerprintBytes(fp);account=bip32.fromBase58(xpub,network);
  if(!account.isNeutered())throw new Error("Import a public account xpub, never an xprv.");
  if(account.depth!==3||account.index!==0x80000000)throw new Error("Expected a BIP84 account xpub at m/84'/0'/0'.");
  $("scan-wallet").disabled=true;$("scan-status").textContent="Importing watch-only descriptors and rescanning the retained Knots blockchain. This can take some time…";
  const tip=await getNodeStatus();if(!tip)throw new Error("Knettermans Knots RPC is unavailable.");
  const result=await postJson("/knatum-api/wallet/scan",{account_xpub:xpub,fingerprint:fp,range_end:5000});
  const generatedIndexes=generatedReceiveIndexes(result.wallet_name);
  const savedChange=Number(localStorage.getItem("knatum-change-"+result.wallet_name)||0);
  scanData={...result,fp,tip:result.height,historyAvailable:true,generated_receive_indexes:generatedIndexes,
   next_receive_index:Math.max(Number(result.next_receive_index||0),generatedIndexes.length?Math.max(...generatedIndexes)+1:0),
   next_change_index:Math.max(Number(result.next_change_index||0),Number.isFinite(savedChange)?savedChange:0)};
  persistWalletProfile(false);renderWallet();
  $("scan-status").textContent="Descriptor wallet scan complete. "+result.history_count+" wallet transactions; "+result.used_addresses.length+" used addresses. "+(result.prune_height>0?"WARNING: pruned node; history before block "+result.prune_height+" may be unavailable.":"Archival node: scan began at genesis.");
  updatePendingBroadcast();
  toast("Watch-only wallet scanned using the Android descriptor-wallet workflow.");
 }catch(e){$("scan-status").textContent=e.message;toast(e.message);}
 finally{$("scan-wallet").disabled=false;}
}
async function createPsbt(){
 try{
  if(!scanData||!account)throw new Error('Scan a wallet first.');
  const recipient=$('recipient').value.trim(),entered=satsFromXbt($('amount').value),feeMode=$('fee-mode').value,amountMode=$('amount-mode').value;
  const feeInput=Number($('fee-rate').value),feeRate=feeMode==='rate'?feeInput:feeInput/250,absoluteFee=Math.round(feeInput);
  if(!recipient||entered<=0||!Number.isFinite(feeInput)||feeInput<=0)throw new Error('Enter a valid recipient, amount and fee.');
  if(feeMode==='rate'&&feeInput>1000000)throw new Error('Fee rate is too high.');
  if(feeMode==='absolute'&&(!Number.isInteger(feeInput)||!Number.isSafeInteger(absoluteFee)||absoluteFee<1))throw new Error('Enter an absolute fee in whole satoshis.');
  bitcoin.address.toOutputScript(recipient,network);
  const eligible=(scanData.utxos||[]).filter(u=>u.spendable&&u.safe&&u.confirmations>0&&u.mature);
  const estimate=n=>feeMode==='absolute'?absoluteFee:Math.ceil(feeRate*(10+68*n+62));
  let amount=amountMode==='total'?entered-estimate(1):entered;
  if(amount<=0)throw new Error('The amount must be greater than the estimated fee.');
  let selected=[];
  if($('selection-mode').value==='manual'){selected=[...document.querySelectorAll('.utxo-select:checked')].map(cb=>scanData.utxos[Number(cb.dataset.index)]);if(!selected.length)throw new Error('Select at least one UTXO or choose automatic selection.');}
  else{const sorted=[...eligible].sort((a,b)=>Number(scanData.transaction_times?.[a.txid]?.time||a.time||0)-Number(scanData.transaction_times?.[b.txid]?.time||b.time||0));let sum=0;for(const u of sorted){selected.push(u);sum+=u.value;if(sum>=(amountMode==='total'?entered:amount+estimate(selected.length)))break;}if(sum<(amountMode==='total'?entered:amount+estimate(selected.length)))throw new Error('Not enough eligible confirmed UTXOs to cover this transaction.');}
  if(selected.some(u=>!u.spendable||!u.safe||u.confirmations<=0||!u.mature))throw new Error('Selected UTXOs must be safe, spendable, confirmed and mature.');
  const changeIndex=Number(scanData.next_change_index||0);if(!Number.isInteger(changeIndex)||changeIndex<0||changeIndex>=5000)throw new Error('The next change address is outside the imported descriptor range.');
  $('create-psbt').disabled=true;$('unsigned-preview').textContent='Asking Knots to fund the selected inputs and calculate the final fee…';
  const created=await postJson('/knatum-api/wallet/create-psbt',{account_xpub:$('xpub').value.trim(),fingerprint:scanData.fp,destination:recipient,amount_sats:amount,fee_rate_sat_vb:feeRate,fee_mode:feeMode,absolute_fee_sats:feeMode==='absolute'?absoluteFee:null,amount_mode:amountMode,total_spend_sats:amountMode==='total'?entered:null,change_index:changeIndex,selected_outpoints:selected.map(u=>({txid:u.txid,vout:u.vout}))});
  const psbt=bitcoin.Psbt.fromBase64(created.psbt,{network});if(!psbt.data.inputs.length)throw new Error('Knots returned a PSBT without inputs.');
  let stripped=0,removed=0;
  for(let i=0;i<psbt.data.inputs.length;i++){const input=psbt.data.inputs[i];if(!input.witnessUtxo)throw new Error('Knots did not attach witness UTXO data to input '+i+'.');if(input.nonWitnessUtxo){const previous=bitcoin.Transaction.fromBuffer(input.nonWitnessUtxo),outpoint=psbt.txInputs[i],txid=Buffer.from(outpoint.hash).reverse().toString('hex');if(previous.getId()!==txid)throw new Error('Previous transaction TXID mismatch.');const output=previous.outs[outpoint.index];if(!output||output.value!==input.witnessUtxo.value||!output.script.equals(input.witnessUtxo.script))throw new Error('Previous transaction does not match witness UTXO data.');removed+=input.nonWitnessUtxo.length;delete input.nonWitnessUtxo;stripped++;}input.sighashType=0x21;const ds=(input.bip32Derivation||[]).filter(d=>d.masterFingerprint.equals(fingerprintBytes(scanData.fp)));if(ds.length!==1)throw new Error('Input '+i+' does not contain the expected fingerprint.');const d=ds[0],m=d.path.match(/^m\/84'\/0'\/0'\/(0|1)\/(\d+)$/);if(!m)throw new Error('Unexpected BIP84 derivation path.');const child=account.derive(Number(m[1])).derive(Number(m[2])),payment=bitcoin.payments.p2wpkh({pubkey:child.publicKey,network});if(!child.publicKey.equals(d.pubkey)||!payment.output.equals(input.witnessUtxo.script))throw new Error('Input does not match the imported account xpub.');}
  unsignedBinary=psbt.toBuffer();$('unsigned-psbt').value=psbt.toBase64();$('download-unsigned').disabled=false;$('show-unsigned-qr').disabled=false;
  const outputs=psbt.txOutputs.map((o,i)=>{let address='(non-standard script)';try{address=bitcoin.address.fromOutputScript(o.script,network);}catch{}return {index:i,address,value_sats:Number(o.value),value_xbt:xbtFromSats(Number(o.value)),change:i===created.changepos};});
  const fee=Number(created.fee_sats||0);$('unsigned-preview').textContent=JSON.stringify({input_count:psbt.data.inputs.length,outputs,fee_sats:fee,fee_xbt:xbtFromSats(fee),fee_mode:feeMode,amount_mode:amountMode,total_wallet_spend_sats:amountMode==='total'?entered:null,auto_selected:$('selection-mode').value==='auto',selected_utxo_count:selected.length,selected_utxo_total_sats:selected.reduce((v,u)=>v+u.value,0),stripped_non_witness_utxo_count:stripped,removed_previous_transaction_bytes:removed,change_index:changeIndex,change_address:created.change_address,sighash:'Unified SIGHASH_ALL (0x21)',inputs:psbt.txInputs.map(i=>({txid:Buffer.from(i.hash).reverse().toString('hex'),vout:i.index}))},null,2);
  scanData.next_change_index=changeIndex+(created.changepos>=0?1:0);try{localStorage.setItem('knatum-change-'+created.wallet_name,String(scanData.next_change_index));}catch{}toast('Knots-funded unsigned PSBT created.');
 }catch(e){$('unsigned-preview').textContent='PSBT creation failed: '+e.message;toast(e.message);}
 finally{$('create-psbt').disabled=!(scanData?.utxos||[]).some(u=>u.spendable&&u.safe&&u.confirmations>0&&u.mature);}
}
function previewSignedPsbt(psbt){if(!account||!scanData)throw new Error("Import the watch-only xpub and fingerprint before reviewing a signed PSBT.");const inputs=psbt.data.inputs,outputsRaw=psbt.txOutputs,fp=fingerprintBytes(scanData.fp);let totalIn=0;for(let i=0;i<inputs.length;i++){const inp=inputs[i];if(inp.sighashType!==0x21)throw new Error("Input "+i+" does not use unified SIGHASH_ALL (0x21).");if(!inp.witnessUtxo||!inp.partialSig||inp.partialSig.length!==1)throw new Error("Input "+i+" is not a supported signed native-SegWit input.");if(!inp.partialSig[0].signature.length||inp.partialSig[0].signature[inp.partialSig[0].signature.length-1]!==0x21)throw new Error("Input "+i+" signature does not end in 0x21.");const derivs=(inp.bip32Derivation||[]).filter(d=>d.masterFingerprint.equals(fp));if(derivs.length!==1)throw new Error("Input "+i+" does not match the imported master fingerprint.");const match=derivs[0],m=match.path.match(/^m\/84'\/0'\/0'\/(0|1)\/(\d+)$/);if(!m)throw new Error("Input "+i+" has an unexpected BIP84 derivation path.");const child=account.derive(Number(m[1])).derive(Number(m[2]));if(!child.publicKey.equals(match.pubkey))throw new Error("Input "+i+" public key does not match the imported xpub.");const payment=bitcoin.payments.p2wpkh({pubkey:child.publicKey,network});if(!payment.output.equals(inp.witnessUtxo.script))throw new Error("Input "+i+" spent script does not match the imported wallet.");totalIn+=Number(inp.witnessUtxo.value);}const outputs=outputsRaw.map((o,i)=>{let address="(non-standard script)";try{address=bitcoin.address.fromOutputScript(o.script,network);}catch{}let isChange=false;const derivs=(psbt.data.outputs[i].bip32Derivation||[]).filter(d=>d.masterFingerprint.equals(fp));if(derivs.length){if(derivs.length!==1)throw new Error("Output "+i+" has ambiguous change derivation metadata.");const d=derivs[0],m=d.path.match(/^m\/84'\/0'\/0'\/1\/(\d+)$/);if(!m)throw new Error("Output "+i+" has an unexpected change derivation path.");const child=account.derive(1).derive(Number(m[1]));if(!child.publicKey.equals(d.pubkey))throw new Error("Output "+i+" change public key does not match the imported xpub.");const payment=bitcoin.payments.p2wpkh({pubkey:child.publicKey,network});if(!payment.output.equals(o.script))throw new Error("Output "+i+" change script does not match the imported wallet.");isChange=true;}return {index:i,address,value_sats:Number(o.value),value_xbt:xbtFromSats(Number(o.value)),change:isChange};});const totalOut=outputs.reduce((s,o)=>s+o.value_sats,0);if(totalOut>totalIn)throw new Error("Outputs exceed the verified input total.");return {inputs:inputs.length,outputs,fee_sats:totalIn-totalOut,fee_xbt:xbtFromSats(totalIn-totalOut),policy:"Wallet-bound BIP84 inputs; unified SIGHASH_ALL (0x21) required"};}
let pendingSignedReview=null;
function renderReviewRows(id,items){const root=$(id);root.innerHTML="";for(const [label,value] of items){const row=document.createElement("div");row.className="tx-review-row";const l=document.createElement("span"),v=document.createElement("strong");l.textContent=label;v.textContent=value;row.append(l,v);root.append(row);}}
async function finalizeSigned(){try{const b64=$("signed-psbt").value.replace(/\s+/g,"");if(!b64)throw new Error("Import the signed PSBT from the Android Offline Signer.");const psbt=bitcoin.Psbt.fromBase64(b64,{network}),preview=previewSignedPsbt(psbt),recipients=preview.outputs.filter(o=>!o.change),change=preview.outputs.filter(o=>o.change).reduce((n,o)=>n+o.value_sats,0),sent=recipients.reduce((n,o)=>n+o.value_sats,0),recipient=recipients.map(o=>o.address).join(", ");pendingSignedReview={b64,preview,recipient,sent,change,fee:preview.fee_sats};renderReviewRows("signed-review-details",[["Recipient",recipient],["Amount sent",xbtFromSats(sent)+" XBT"],["Network fee",xbtFromSats(preview.fee_sats)+" XBT"],["Total deducted",xbtFromSats(sent+preview.fee_sats)+" XBT"],["Change returned",xbtFromSats(change)+" XBT"],["Inputs used",String(preview.inputs)]]);$("signed-review-dialog").showModal();}catch(e){signedRaw=null;reviewedTxid=null;$("broadcast-box").classList.add("hidden");$("finalize-preview").textContent="Validation failed: "+e.message;toast(e.message);}}
async function confirmSignedReview(){if(!pendingSignedReview)return;$("signed-review-dialog").close();$("finalize-preview").textContent="Asking Knots to verify signatures and finalize…";try{const result=await postJson("/knatum-api/node/finalize",{psbt:pendingSignedReview.b64});if(!result.allowed)throw new Error("Knots rejected this transaction: "+(result.reject_reason||"not accepted"));signedRaw=result.raw_tx_hex;reviewedTxid=result.txid;const actualFee=Math.round(Number(result.fee_btc||0)*100000000);pendingSignedReview.fee=actualFee;$("finalize-preview").textContent="Knots verified and finalized. TXID: "+result.txid+" · "+result.vsize+" vB.";$("broadcast-box").classList.remove("hidden");$("broadcast").disabled=false;toast("Knots finalized and accepted the transaction for mempool.");}catch(e){signedRaw=null;reviewedTxid=null;$("broadcast-box").classList.add("hidden");$("finalize-preview").textContent="Validation failed: "+e.message;toast(e.message);}}
function updatePendingBroadcast(){if(!scanData?.wallet_name)return;const key="knatum-pending-"+scanData.wallet_name;const txid=localStorage.getItem(key);if(!txid)return;const tx=(scanData.transactions||[]).find(item=>item.txid===txid);if(tx&&Number(tx.confirmations)>0){localStorage.removeItem(key);toast("Your broadcast transaction is confirmed.");}else{$("scan-status").textContent+=" Pending broadcast: "+txid;}}
async function broadcast(){try{if(!signedRaw||!reviewedTxid||!pendingSignedReview)throw new Error("No validated transaction is ready.");const p=pendingSignedReview;renderReviewRows("broadcast-review-details",[["Recipient",p.recipient],["Amount sent",xbtFromSats(p.sent)+" XBT"],["Network fee",xbtFromSats(p.fee)+" XBT"],["Total deducted",xbtFromSats(p.sent+p.fee)+" XBT"],["Change returned",xbtFromSats(p.change)+" XBT"]]);$("broadcast-txid").textContent=reviewedTxid;$("broadcast-confirm-dialog").showModal();}catch(e){toast(e.message);}}
async function confirmBroadcast(){$("broadcast-confirm-dialog").close();try{const result=await postJson("/knatum-api/node/broadcast",{raw_tx_hex:signedRaw,txid:reviewedTxid,confirmed:true});if(scanData?.wallet_name)localStorage.setItem("knatum-pending-"+scanData.wallet_name,result.txid);toast("Broadcast accepted: "+result.txid+". Refresh wallet information to track confirmation.");$("broadcast").disabled=true;}catch(e){toast(e.message);}}
function clearWallet(){account=null;scanData=null;signedRaw=null;reviewedTxid=null;unsignedBinary=null;$("generate-receive-address").disabled=true;$("restore-android-receive-index").disabled=true;$("unlock-wallet-utxos").disabled=true;$("history").innerHTML="";$("history").classList.add("empty");["xpub","fingerprint","recipient","amount","signed-psbt","unsigned-psbt"].forEach(id=>$(id).value="");$("wallet-summary").classList.add("hidden");$("addresses").textContent="Scan an account to display its used addresses and next receive address.";$("addresses").classList.add("empty");$("utxos").textContent="No wallet scan yet.";$("utxos").classList.add("empty");$("create-psbt").disabled=true;$("download-unsigned").disabled=true;$("show-unsigned-qr").disabled=true;$("broadcast-box").classList.add("hidden");$("scan-status").textContent="Wallet cleared.";}
function setup(){setupTabs();walletProfiles=readLocalArray("knatum-wallet-profiles");savedRecipients=readLocalArray("knatum-saved-recipients");refreshWalletProfiles();refreshSavedRecipients();setupWalletFeatures({bitcoin,bip32,network,toast,getUnsignedPsbt:()=>unsignedBinary,setSignedPsbt:value=>{$("signed-psbt").value=value;}});$("wallet-profile-select").addEventListener("change",selectWalletProfile);$("save-wallet-profile").addEventListener("click",()=>{try{persistWalletProfile(true);}catch(e){toast(e.message);}});$("delete-wallet-profile").addEventListener("click",deleteWalletProfile);$("reference-psbt-file").addEventListener("change",e=>{const file=e.target.files[0];if(file)detectFingerprintFromReferencePsbt(file).catch(err=>toast(err.message));});$("saved-recipient").addEventListener("change",e=>{const item=savedRecipients[Number(e.target.value)];if(item)$("recipient").value=item.address;});$("save-recipient").addEventListener("click",()=>{try{saveRecipient();}catch(e){toast(e.message);}});$("generate-receive-address").addEventListener("click",()=>{try{generateNextReceiveAddress();}catch(e){toast(e.message);}});$("restore-android-receive-index").addEventListener("click",()=>{try{restoreAndroidReceiveIndex();}catch(e){toast(e.message);}});$("unlock-wallet-utxos").addEventListener("click",()=>unlockReservedUtxos().catch(e=>toast(e.message)));$("refresh-wallet").addEventListener("click",scanWallet);$("scan-wallet").addEventListener("click",scanWallet);$("clear-wallet").addEventListener("click",clearWallet);$("create-psbt").addEventListener("click",createPsbt);$("confirm-signed-review").addEventListener("click",confirmSignedReview);$("cancel-signed-review").addEventListener("click",()=>$("signed-review-dialog").close());$("confirm-broadcast").addEventListener("click",confirmBroadcast);$("cancel-broadcast").addEventListener("click",()=>$("broadcast-confirm-dialog").close());$("download-unsigned").addEventListener("click",()=>{if(unsignedBinary)downloadBytes(unsignedBinary,"knatum-unsigned.psbt","application/octet-stream");});$("signed-file").addEventListener("change",e=>{if(e.target.files[0])loadSignedFile(e.target.files[0]).catch(err=>toast(err.message));});$("finalize-psbt").addEventListener("click",finalizeSigned);$("broadcast").addEventListener("click",broadcast);getNodeStatus();setInterval(getNodeStatus,15000);}
document.addEventListener("DOMContentLoaded",setup);
