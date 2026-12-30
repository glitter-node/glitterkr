(function () {
  "use strict";

  const theme=window.GKRTheme, colors=window.GKRThemeColors;
  const dialog=document.getElementById("gkr-theme-settings");
  const openers=Array.from(document.querySelectorAll("[data-gkr-theme-settings-open]"));
  if(!theme||!colors||!dialog||typeof dialog.showModal!=="function"||typeof dialog.close!=="function") return;

  const pageScope=dialog.dataset.previewOnly==="false";
  const adaptive=pageScope?window.GKRAdaptiveTheme:null;
  const byId=name=>document.getElementById("gkr-theme-"+name);
  const form=byId("settings-form"), preview=byId("preview"), status=byId("status");
  const fieldset=byId("color-controls"), save=byId("save"), preset=byId("preset");
  const hex=byId("hex"), hexMessage=byId("hex-message"), applied=byId("applied-color");
  const sliders={hue:byId("hue"),chroma:byId("chroma"),brightness:byId("brightness")};
  const modes=Array.from(form.querySelectorAll('input[name="gkr-mode"]'));
  const properties={
    "--gkr-preview-bg":"--color-bg",
    "--gkr-preview-text":"--color-text-page",
    "--gkr-preview-card":"--color-surface",
    "--gkr-preview-card-text":"--color-text-surface",
    "--gkr-preview-link":"--color-link-text-surface",
    "--gkr-preview-input":"--color-input-bg",
    "--gkr-preview-input-text":"--color-text-input",
    "--gkr-preview-border":"--color-control-border-surface",
    "--gkr-preview-input-border":"--color-control-border-input",
    "--gkr-preview-action":"--color-action-bg",
    "--gkr-preview-action-text":"--color-action-text"
  };
  const presets={teal:{hue:180,chroma:35},blue:{hue:245,chroma:30},warm:{hue:65,chroma:20}};
  const validHex=value=>typeof value==="string"&&/^#[0-9a-f]{6}$/i.test(value);
  const sameProfile=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  const samePreference=(a,b)=>a.mode===b.mode&&sameProfile(a.profile,b.profile);
  let baseline=null, draft=null, opener=null, rule=null, timer=null;
  let invalid=false, unavailable=false, conflict=false, explicitReset=false, committing=false;
  let retryMode=false, retryProfile=false;
  let media=null;
  try { media=window.matchMedia("(prefers-color-scheme: dark)"); } catch (_) {}

  function effective(mode) {
    return mode==="system"?(media&&media.matches?"dark":"light"):mode;
  }

  function defaultColor(mode) {
    return effective(mode)==="dark"?(document.body.hasAttribute("data-show-notice")?"#0b1220":"#03040a"):"#ffffff";
  }

  function seed(mode) {
    const hue=colors.fromHex("#0f766e").hue;
    return colors.profileFromHex(defaultColor(mode),hue).profile;
  }

  function presetProfile(name) {
    const value=presets[name];
    return {version:1,hue:value.hue,chroma:value.chroma,brightness:effective(draft.mode)==="dark"?12:90};
  }

  function currentPreset() {
    if(!draft.profile) return "default";
    return Object.keys(presets).find(name=>sameProfile(draft.profile,presetProfile(name)))||"custom";
  }

  function findRule() {
    try {
      const sheet=document.getElementById("gkr-theme-settings-css").sheet;
      const matches=Array.from(sheet.cssRules).filter(item=>item.selectorText==='#gkr-theme-preview[data-preview-kind="custom"]');
      return matches.length===1?matches[0].style:null;
    } catch (_) { return null; }
  }

  function clearRule() {
    if(rule) for(const property of Object.keys(properties)){
      try { rule.removeProperty(property); } catch (_) {}
    }
    preview.dataset.previewKind="default";
  }

  function stopTimer() {
    if(timer!==null) window.clearTimeout(timer);
    timer=null;
  }

  function syncSave() {
    save.disabled=conflict||invalid||(unavailable&&!(pageScope&&draft.profile===null)&&(!sameProfile(draft.profile,baseline.profile)||explicitReset||retryProfile));
  }

  function showStatus(message) {
    status.textContent=message?status.dataset[message]:"";
  }

  function setInvalid(value,message="") {
    invalid=value;
    if(value)hex.setAttribute("aria-invalid","true");
    else hex.removeAttribute("aria-invalid");
    hexMessage.textContent=message?status.dataset[message]:"";
    syncSave();
  }

  function disablePreview() {
    unavailable=true;
    clearRule();
    fieldset.disabled=!pageScope;
    if(pageScope)for(const control of [preset,hex,...Object.values(sliders)])control.disabled=true;
    showStatus("unavailable");
    syncSave();
  }

  function syncControls(preserveHex=false) {
    const value=draft.profile||seed(draft.mode);
    for(const [key,input] of Object.entries(sliders)){
      input.value=String(value[key]);
      byId(key+"-value").textContent=value[key]+(key==="hue"?"°":"%");
    }
    for(const input of modes)input.checked=input.value===draft.mode;
    preset.value=currentPreset();
    const color=draft.profile?colors.backgroundHex(value.hue,value.brightness,value.chroma):defaultColor(draft.mode);
    if(!preserveHex)hex.value=color.toUpperCase();
    applied.textContent=color.toUpperCase();
    preview.dataset.previewMode=effective(draft.mode);
  }

  function render() {
    stopTimer();
    if(!draft||!dialog.open)return false;
    try{
      preview.dataset.previewMode=effective(draft.mode);
      if(!draft.profile){
        clearRule();
        applied.textContent=defaultColor(draft.mode).toUpperCase();
        return true;
      }
      if(!rule){disablePreview();return false;}
      const palette=adaptive?adaptive.preview(draft.profile):colors.paletteForProfile(draft.profile);
      if(!palette||!Object.values(properties).every(key=>validHex(palette[key]))){disablePreview();return false;}
      for(const [property,key] of Object.entries(properties))rule.setProperty(property,palette[key]);
      if(Object.entries(properties).some(([property,key])=>rule.getPropertyValue(property).trim().toLowerCase()!==palette[key].toLowerCase())){
        disablePreview();
        return false;
      }
      preview.dataset.previewKind="custom";
      applied.textContent=palette["--color-bg"].toUpperCase();
      return true;
    }catch(_){disablePreview();return false;}
  }

  function scheduleRender() {
    stopTimer();
    timer=window.setTimeout(render,65);
  }

  function updateProfile(profile,preserveHex=false) {
    if(!dialog.open||conflict||(unavailable&&!(pageScope&&profile===null)))return;
    draft.profile=profile;
    explicitReset=profile===null;
    setInvalid(false);
    showStatus("");
    syncControls(preserveHex);
    scheduleRender();
  }

  function open(event) {
    if(dialog.open)return;
    opener=event.currentTarget;
    baseline=theme.getState();
    draft={mode:baseline.mode,profile:baseline.profile};
    explicitReset=false;
    retryMode=false;
    retryProfile=false;
    conflict=false;
    unavailable=false;
    rule=findRule();
    fieldset.disabled=false;
    for(const control of [preset,hex,...Object.values(sliders)])control.disabled=false;
    showStatus("");
    setInvalid(false);
    syncControls();
    try { dialog.showModal(); }
    catch (_) { opener=null; draft=null; return; }
    if(!rule||(pageScope&&(!adaptive||!adaptive.available())))disablePreview();
    else render();
    byId("close").focus({preventScroll:true});
  }

  function close() {
    if(dialog.open)dialog.close();
  }

  function cleanup() {
    stopTimer();
    clearRule();
    draft=null;
    baseline=null;
    if(opener&&opener.isConnected)opener.focus({preventScroll:true});
    opener=null;
  }

  for(const input of modes)input.addEventListener("change",()=>{
    if(!dialog.open||conflict)return;
    draft.mode=input.value;
    syncControls(invalid);
    if(!unavailable&&!invalid)scheduleRender();
    syncSave();
  });

  for(const [key,input] of Object.entries(sliders))input.addEventListener("input",()=>{
    if(!dialog.open||unavailable||conflict)return;
    const value=draft.profile||seed(draft.mode);
    updateProfile({...value,[key]:Number(input.value)});
  });

  preset.addEventListener("change",()=>{
    if(!dialog.open||unavailable||conflict)return;
    if(preset.value==="default")updateProfile(null);
    else if(Object.prototype.hasOwnProperty.call(presets,preset.value))updateProfile(presetProfile(preset.value));
  });

  hex.addEventListener("input",()=>{
    if(!dialog.open||unavailable||conflict)return;
    if(!validHex(hex.value)){
      setInvalid(true,"invalid");
      return;
    }
    const old=draft.profile||seed(draft.mode);
    const converted=colors.profileFromHex(hex.value,old.hue);
    if(!converted){setInvalid(true,"invalid");return;}
    const requested=hex.value.toLowerCase();
    updateProfile(converted.profile,true);
    if(converted.applied.toLowerCase()!==requested)hexMessage.textContent=status.dataset.approximate;
  });

  byId("reset").addEventListener("click",()=>updateProfile(null));
  byId("cancel").addEventListener("click",close);
  byId("close").addEventListener("click",close);
  dialog.addEventListener("cancel",event=>{event.preventDefault();close();});
  dialog.addEventListener("close",cleanup);
  for(const eventName of ["selectstart","contextmenu"])dialog.addEventListener(eventName,event=>{
    if(event.target===hex)event.stopPropagation();
  });

  form.addEventListener("submit",event=>{
    event.preventDefault();
    if(!dialog.open||conflict||invalid||save.disabled)return;
    const profileChanged=!sameProfile(draft.profile,baseline.profile)||explicitReset||retryProfile;
    if(profileChanged&&!render())return;
    if(!samePreference(theme.getState(),baseline)){
      conflict=true;showStatus("conflict");syncSave();return;
    }
    const results=[];
    committing=true;
    try{
      if(draft.mode!==baseline.mode||retryMode){
        const result=theme.setMode(draft.mode);
        retryMode=!result.applied||!result.persisted;
        results.push(result);
      }
      if(profileChanged){
        const result=draft.profile?theme.saveProfile(draft.profile):theme.resetProfile();
        retryProfile=!result.applied||!result.persisted;
        results.push(result);
      }
    }finally{committing=false;}
    if(results.some(result=>!result.applied||!result.persisted)){
      baseline=theme.getState();
      showStatus("storage");
      syncSave();
      return;
    }
    if(pageScope&&draft.profile&&(!adaptive||!adaptive.isApplied(draft.profile))){
      baseline=theme.getState();
      showStatus("applyUnavailable");
      return;
    }
    close();
  });

  theme.subscribe(state=>{
    if(!dialog.open||!draft||committing)return;
    if(!samePreference(state,baseline)){
      conflict=true;showStatus("conflict");syncSave();
    }else if(draft.mode==="system"&&!draft.profile&&!unavailable&&!invalid){
      syncControls();
      scheduleRender();
    }
  });

  const mediaChanged=()=>{
    if(dialog.open&&draft&&draft.mode==="system"&&!unavailable&&!invalid&&!conflict){
      syncControls();
      scheduleRender();
    }
  };
  if(media){
    if(typeof media.addEventListener==="function")media.addEventListener("change",mediaChanged);
    else if(typeof media.addListener==="function")media.addListener(mediaChanged);
  }

  for(const button of openers){
    button.addEventListener("click",open);
    button.hidden=false;
  }
})();
