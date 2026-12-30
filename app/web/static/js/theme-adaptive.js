(function () {
  "use strict";

  const root=document.documentElement;
  const colors=window.GKRThemeColors;
  const theme=window.GKRTheme;
  const validHex=value=>typeof value==="string"&&/^#[0-9a-f]{6}$/i.test(value);
  const rgb=value=>value.slice(1).match(/../g).map(part=>parseInt(part,16));
  const hex=value=>"#"+value.map(part=>part.toString(16).padStart(2,"0")).join("");
  const blend=(from,to,amount)=>hex(rgb(from).map((value,index)=>Math.round(value+(rgb(to)[index]-value)*amount)));
  const ratio=(a,b)=>colors.contrast(rgb(a),rgb(b));
  const meets=(ink,backgrounds,target)=>backgrounds.every(background=>ratio(ink,background)>=target);

  function fit(candidate,anchor,backgrounds,target) {
    if(meets(candidate,backgrounds,target))return candidate;
    if(!meets(anchor,backgrounds,target))throw new Error("Contrast target unavailable");
    let low=0,high=1;
    for(let i=0;i<12;i++){
      const mid=(low+high)/2;
      if(meets(blend(candidate,anchor,mid),backgrounds,target))high=mid;
      else low=mid;
    }
    const result=blend(candidate,anchor,high);
    return meets(result,backgrounds,target)?result:anchor;
  }

  const names=Object.freeze([
    "bg","panel","raised","header","input","sunken","hover","selected","text","muted","link","link-hover",
    "border","focus","action","action-text","action-hover","action-hover-text","action-active","action-active-text",
    "success-bg","success-text","warning-bg","warning-text","danger-bg","danger-text","info-bg","info-text","neutral-bg","neutral-text",
    "moderator-bg","moderator-text","administrator-bg","administrator-text","success-ink","warning-ink","danger-ink","info-ink"
  ]);

  function map(profile) {
    if(!colors)return null;
    try{
      const p=colors.paletteForProfile(profile);
      if(!p)return null;
      const take=name=>{
        const value=p[name];
        if(!validHex(value))throw new Error("Invalid palette color");
        return value.toLowerCase();
      };
      const c=name=>take("--color-"+name);
      const bg=c("bg");
      const text=hex(colors.foreground(rgb(bg)));
      const scheme=text==="#ffffff"?"dark":"light";
      const opposite=scheme==="dark"?"#000000":"#ffffff";
      const surface=name=>fit(c(name),opposite,[text],5.0);
      const out={
        bg,panel:surface("surface"),raised:surface("surface-raised"),header:surface("header"),
        input:surface("input-bg"),sunken:surface("surface-sunken"),
        hover:surface("hover-bg-surface"),selected:surface("selection-bg-surface"),text
      };
      const backgrounds=Object.values(out).slice(0,8);
      for(const [name,source] of Object.entries({
        muted:"muted-page",link:"link-text-surface","link-hover":"accent-text-hover-surface",
        "success-ink":"success-text-page","warning-ink":"warning-text-page","danger-ink":"danger-text-page","info-ink":"info-text-page"
      }))out[name]=fit(c(source),text,backgrounds,4.5);
      out.border=fit(c("control-border-surface"),text,backgrounds,3);
      out.focus=fit(c("focus-surface"),text,backgrounds,3.5);
      for(const [name,source] of Object.entries({
        action:"action-bg","action-text":"action-text","action-hover":"action-hover",
        "action-hover-text":"action-hover-text","action-active":"action-active","action-active-text":"action-active-text"
      }))out[name]=c(source);
      for(const status of ["success","warning","danger","info","neutral","moderator","administrator"]){
        out[status+"-bg"]=take("--badge-"+status+"-bg");
        out[status+"-text"]=take("--badge-"+status+"-text");
      }
      if(!names.every(name=>validHex(out[name]))||Object.keys(out).length!==names.length)return null;
      return {scheme,values:out};
    }catch(_){return null;}
  }

  function preview(profile) {
    const mapped=map(profile);
    if(!mapped)return null;
    const v=mapped.values;
    return {
      "--color-bg":v.bg,"--color-text-page":v.text,"--color-surface":v.panel,"--color-text-surface":v.text,
      "--color-link-text-surface":v.link,"--color-input-bg":v.input,"--color-text-input":v.text,
      "--color-control-border-surface":v.border,"--color-control-border-input":v.border,
      "--color-action-bg":v.action,"--color-action-text":v["action-text"]
    };
  }

  let rule=null,usable=false,applied=null;
  if(root&&theme&&colors){
    try{
      const link=document.getElementById("gkr-adaptive-theme-css");
      const matches=Array.from(link.sheet.cssRules).filter(item=>item.selectorText==='html[data-gkr-palette="custom"]');
      if(matches.length===1){
        rule=matches[0].style;
        rule.setProperty("--gkr-adaptive-bg","#000000");
        usable=rule.getPropertyValue("--gkr-adaptive-bg").trim()==="#000000";
        rule.removeProperty("--gkr-adaptive-bg");
      }
    }catch(_){usable=false;}
  }

  function reset() {
    root.removeAttribute("data-gkr-palette");
    root.removeAttribute("data-gkr-polarity");
    applied=null;
    if(rule)for(const name of names){
      try{rule.removeProperty("--gkr-adaptive-"+name);}catch(_){}
    }
  }

  function apply(state) {
    const profile=state.profile;
    if(!profile){reset();return;}
    const signature=JSON.stringify(profile);
    if(applied===signature)return;
    if(!usable){reset();return;}
    const mapped=map(profile);
    if(!mapped){reset();return;}
    try{
      for(const name of names)rule.setProperty("--gkr-adaptive-"+name,mapped.values[name]);
      if(names.some(name=>rule.getPropertyValue("--gkr-adaptive-"+name).trim().toLowerCase()!==mapped.values[name]))throw new Error("Palette readback failed");
      root.setAttribute("data-gkr-polarity",mapped.scheme);
      root.setAttribute("data-gkr-palette","custom");
      applied=signature;
    }catch(_){usable=false;reset();}
  }

  window.GKRAdaptiveTheme=Object.freeze({
    map,preview,available:()=>usable,isApplied:profile=>applied===JSON.stringify(profile)
  });

  if(theme&&root){
    apply(theme.getState());
    theme.subscribe(apply);
  }
})();
