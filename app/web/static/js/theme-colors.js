(function () {
  'use strict';
  const defaultBackgroundChroma=0;
  const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
  function linearColor(l, c, h) {
    const angle = h * Math.PI / 180;
    const chroma=c;
      const a = chroma * Math.cos(angle), b = chroma * Math.sin(angle);
      const x = (l + .3963377774*a + .2158037573*b)**3;
      const y = (l - .1055613458*a - .0638541728*b)**3;
      const z = (l - .0894841775*a - 1.291485548*b)**3;
      return [4.0767416621*x-3.3077115913*y+.2309699292*z,-1.2684380046*x+2.6097574011*y-.3413193965*z,-.0041960863*x-.7034186147*y+1.707614701*z];
  }
  const gamutCache=new Map();
  function maxChroma(l,h) {
    const key=l+':'+h;
    if(gamutCache.has(key)) return gamutCache.get(key);
    let low=0,high=.5;
    for(let i=0;i<18;i++) {const mid=(low+high)/2;if(linearColor(l,mid,h).every(v=>v>=0&&v<=1)) low=mid;else high=mid;}
    if(gamutCache.size>=512) gamutCache.delete(gamutCache.keys().next().value);
    gamutCache.set(key,low);return low;
  }
  function color(l,c,h) {
    const convert=chroma=>linearColor(l,chroma,h);
    let low=0, high=c;
    for(let i=0;i<16;i++) { const mid=(low+high)/2; if(convert(mid).every(v=>v>=0&&v<=1)) low=mid; else high=mid; }
    return convert(low).map(v=>Math.round(clamp(v<=.0031308?12.92*v:1.055*v**(1/2.4)-.055,0,1)*255));
  }
  function toOklch(rgb) {
    const linear=rgb.map(v=>{v/=255;return v<=.04045?v/12.92:((v+.055)/1.055)**2.4;});
    const x=Math.cbrt(.4122214708*linear[0]+.5363325363*linear[1]+.0514459929*linear[2]);
    const y=Math.cbrt(.2119034982*linear[0]+.6806995451*linear[1]+.1073969566*linear[2]);
    const z=Math.cbrt(.0883024619*linear[0]+.2817188376*linear[1]+.6299787005*linear[2]);
    const a=1.9779984951*x-2.428592205*y+.4505937099*z;
    const b=.0259040371*x+.7827717662*y-.808675766*z;
    return {l:.2104542553*x+.793617785*y-.0040720468*z,c:Math.hypot(a,b),h:(Math.atan2(b,a)*180/Math.PI+360)%360};
  }
  function background(hue,lightness,chroma=null) {
    const l=.16+.78*lightness/100;
    return color(l,maxChroma(l,hue)*(chroma ?? defaultBackgroundChroma)/100,hue);
  }
  function fromHex(value,previousHue=221) {
    if(typeof value!=='string'||!/^#[0-9a-f]{6}$/i.test(value)) return null;
    const rgb=[1,3,5].map(i=>parseInt(value.slice(i,i+2),16));
    const oklch=toOklch(rgb);
    const achromatic=oklch.c<.0001;
    const baseHue=achromatic?previousHue:Math.round(oklch.h)%360;
    const baseLevel=Math.round(clamp((oklch.l-.16)/.78*100,0,100));
    const targetA=oklch.c*Math.cos(oklch.h*Math.PI/180),targetB=oklch.c*Math.sin(oklch.h*Math.PI/180);
    let best=null;
    for(const deltaHue of (achromatic?[0]:[0,-1,1])) for(const deltaLevel of [0,-1,1]) {
      const hue=(baseHue+deltaHue+360)%360,lightness=clamp(baseLevel+deltaLevel,0,100);
      const maximum=maxChroma(.16+.78*lightness/100,hue);
      const baseChroma=maximum>0?Math.round(clamp(oklch.c/maximum*100,0,100)):0;
      for(const deltaChroma of (achromatic?[0]:[0,-1,1])) {
        const chroma=achromatic?0:clamp(baseChroma+deltaChroma,0,100);
        const rgb=background(hue,lightness,chroma),mapped=toOklch(rgb);
        const score=(mapped.l-oklch.l)**2+(mapped.c*Math.cos(mapped.h*Math.PI/180)-targetA)**2+(mapped.c*Math.sin(mapped.h*Math.PI/180)-targetB)**2;
        if(best===null||score<best.score) best={hue,lightness,chroma,applied:hex(rgb),score};
      }
    }
    return {hue:best.hue,lightness:best.lightness,chroma:best.chroma,applied:best.applied};
  }
  function luminance(rgb) {
    const a=rgb.map(n=>{const v=n/255; return v<=.04045?v/12.92:((v+.055)/1.055)**2.4;});
    return .2126*a[0]+.7152*a[1]+.0722*a[2];
  }
  const contrast=(a,b)=>(Math.max(luminance(a),luminance(b))+.05)/(Math.min(luminance(a),luminance(b))+.05);
  const hex=c=>'#'+c.map(v=>v.toString(16).padStart(2,'0')).join('');
  const foreground=bg=>contrast([0,0,0],bg)>=contrast([255,255,255],bg)?[0,0,0]:[255,255,255];
  function primaryAction(source) {
    const valid=Array.isArray(source)&&source.length===3&&source.every(value=>Number.isInteger(value)&&value>=0&&value<=255);
    const original=valid?source:[0,0,0];
    const coordinates=toOklch(original),chroma=coordinates.c<.0001?0:coordinates.c,white=[255,255,255];
    function fit(limit,target) {
      const initial=color(limit,chroma,coordinates.h);
      if(contrast(white,initial)>=target) return {rgb:initial,lightness:limit};
      let low=0,high=limit,best={rgb:color(0,chroma,coordinates.h),lightness:0};
      for(let index=0;index<18;index++) {
        const mid=(low+high)/2,rgb=color(mid,chroma,coordinates.h);
        if(contrast(white,rgb)>=target) {low=mid;best={rgb,lightness:mid};} else high=mid;
      }
      return best;
    }
    const base=contrast(white,original)>=6?{rgb:original,lightness:coordinates.l}:fit(coordinates.l,6);
    const hover=fit(Math.min(1,base.lightness+.025),5.5);
    const active=fit(Math.max(0,base.lightness-.025),6);
    const ink=background=>contrast(white,background)>=4.5?white:foreground(background);
    return {background:base.rgb,hover:hover.rgb,active:active.rgb,foreground:ink(base.rgb),hoverForeground:ink(hover.rgb),activeForeground:ink(active.rgb),fallback:!valid||[base,hover,active].some(state=>contrast(white,state.rgb)<4.5)};
  }
  const surfaceRelationships={
    surface:{parent:'bg',strength:.35},'surface-raised':{parent:'bg',strength:.7},
    header:{parent:'bg',strength:.24},'surface-sunken':{parent:'bg',scale:.72},'input-bg':{parent:'bg',scale:.82}
  };
  const contextRelationships={
    page:{surface:'bg',parent:null},header:{surface:'header',parent:'page'},
    surface:{surface:'surface',parent:'page'},raised:{surface:'surface-raised',parent:'surface'},
    input:{surface:'input-bg',parent:'surface'},sunken:{surface:'surface-sunken',parent:'surface'},
    soft:{surface:'primary-soft',parent:'surface'}
  };
  const contrastPolicies={
    text:{minimum:4.5,target:7,tolerance:.5,priority:'legibility'},
    secondary:{minimum:4.5,target:5.5,tolerance:.25,priority:'harmony'},
    accent:{minimum:4.5,target:5.5,tolerance:.5,priority:'chroma'},
    boundary:{minimum:3,target:3.25,tolerance:.25,priority:'target'},
    focus:{minimum:3,target:3.5,tolerance:.5,priority:'visibility'},
    scrollbar:{minimum:3,target:3.25,tolerance:.25,priority:'target'},
    scrollbarHover:{minimum:4,target:4.25,tolerance:.25,priority:'target'}
  };
  const neutralCandidates=Array.from({length:256},(_,value)=>{const rgb=[value,value,value];return {rgb,luminance:luminance(rgb)};});
  const candidatePools=new Map();
  const stateRelationships={hover:{strength:.2,chroma:.023},button:{strength:.14,chroma:.012},active:{strength:.28,chroma:.045},selected:{alpha:.16}};
  function semanticTokenResolver(tokens,aliases) {
    for(const [key,value] of Object.entries(aliases)) tokens['--color-'+key]=`var(--color-${value})`;
  }
  function relationalOptimizer() {
    const chromaticCache=new Map(),neutralCache=new Map();
    const polarity=(ink,bg)=>luminance(ink)>luminance(bg)?1:-1;
    function neutral(background,neighbor=null,goal=contrastPolicies.text.target,minimum=contrastPolicies.text.minimum,policyName='text') {
      const policy=contrastPolicies[policyName];
      const key=hex(background)+':'+(neighbor?hex(neighbor):'')+':'+goal+':'+minimum+':'+policyName;
      if(neutralCache.has(key)) return neutralCache.get(key);
      const backgroundY=luminance(background);
      const eligible=neutralCandidates.map(c=>({...c,ratio:(Math.max(c.luminance,backgroundY)+.05)/(Math.min(c.luminance,backgroundY)+.05)})).filter(c=>c.ratio>=minimum);
      eligible.sort((a,b)=>{
        const harmony=neighbor?(Number(polarity(b.rgb,background)===polarity(neighbor,background))-Number(polarity(a.rgb,background)===polarity(neighbor,background))):0;
        if(policy.priority==='legibility'||policy.priority==='visibility') return b.ratio-a.ratio||harmony||a.rgb[0]-b.rgb[0];
        const band=Number(Math.abs(a.ratio-goal)>policy.tolerance)-Number(Math.abs(b.ratio-goal)>policy.tolerance);
        const distance=Math.abs(a.ratio-goal)-Math.abs(b.ratio-goal);
        return (policy.priority==='target'?distance||harmony:harmony||band||distance)||a.rgb[0]-b.rgb[0];
      });
      const result=eligible[0]?.rgb??foreground(background);
      neutralCache.set(key,result);return result;
    }
    function chromatic(background,target,chroma,hue,neighbor=null,goal=target,policyName='accent') {
      const policy=contrastPolicies[policyName];
      const key=hex(background)+':'+target+':'+chroma+':'+hue+':'+(neighbor?hex(neighbor):'')+':'+goal+':'+policyName;
      if(chromaticCache.has(key)) return chromaticCache.get(key);
      const poolKey=hue+':'+chroma;
      if(!candidatePools.has(poolKey)) {
      const pool=[];
      for(let index=1;index<200;index++) {
        const lightness=index/200,rgb=color(lightness,chroma,hue);
        if(Math.max(...rgb)===Math.min(...rgb)) continue;
        pool.push({rgb,luminance:luminance(rgb),chroma:toOklch(rgb).c,distance:Math.abs(lightness-.6)});
      }
      if(candidatePools.size>=24) candidatePools.delete(candidatePools.keys().next().value);
      candidatePools.set(poolKey,pool);
      }
      const backgroundY=luminance(background);
      const candidates=candidatePools.get(poolKey).map(c=>({...c,ratio:(Math.max(c.luminance,backgroundY)+.05)/(Math.min(c.luminance,backgroundY)+.05)})).filter(c=>c.ratio>=target);
      const eligible=candidates;
      eligible.sort((a,b)=>{
        const harmony=neighbor?(Number(polarity(b.rgb,background)===polarity(neighbor,background))-Number(polarity(a.rgb,background)===polarity(neighbor,background))):0;
        if(policy.priority==='visibility') return b.ratio-a.ratio||harmony||b.chroma-a.chroma||a.distance-b.distance;
        const distance=Math.abs(a.ratio-goal)-Math.abs(b.ratio-goal);
        const band=Number(Math.abs(a.ratio-goal)>policy.tolerance)-Number(Math.abs(b.ratio-goal)>policy.tolerance);
        if(policy.priority==='target') return distance||harmony||b.chroma-a.chroma||a.distance-b.distance;
        const chromaLoss=Math.floor(Math.max(0,chroma-a.chroma)/.005)-Math.floor(Math.max(0,chroma-b.chroma)/.005);
        return chromaLoss||harmony||band||distance||b.chroma-a.chroma||a.distance-b.distance;
      });
      const result=eligible[0]?.rgb??neutral(background,neighbor,goal,target,policyName);
      chromaticCache.set(key,result);return result;
    }
    return {neutral,chromatic};
  }
  function buildPalette(hue, lightness, chroma=defaultBackgroundChroma) {
    const h=Number.isInteger(hue)&&hue>=0&&hue<=360?hue%360:221;
    const level=Number.isInteger(lightness)&&lightness>=0&&lightness<=100?lightness:100;
    const l=.16+.78*level/100;
    const canvasChroma=maxChroma(l,h)*chroma/100;
    const surfaceChroma=Math.min(.07,canvasChroma*.4);
    const roleChroma=value=>Math.min(.09,surfaceChroma*value/.012);
    const optimizer=relationalOptimizer();
    const colors={}, tokens={'--theme-hue':String(h),'--theme-lightness':String(level),'--theme-chroma':String(canvasChroma)};
    const put=(name,value)=>{colors[name]=value; tokens['--color-'+name]=hex(value);return value;};
    const composite=(over,under,alpha)=>over.map((v,i)=>Math.round(v*alpha+under[i]*(1-alpha)));
    function atLuminance(target,chroma=surfaceChroma) {
      let low=0,high=1;
      for(let i=0;i<18;i++) {
        const mid=(low+high)/2;
        if(luminance(color(mid,chroma,h))<target) low=mid; else high=mid;
      }
      return color((low+high)/2,chroma,h);
    }
    function lift(background,strength,chroma=surfaceChroma) {
      const y=luminance(background),headroom=Math.max(.0001,1-y);
      return atLuminance(y+headroom*(1-Math.exp(-strength*(y+.05)/headroom)),chroma);
    }
    put('bg',background(h,level,chroma));
    for(const [name,relation] of Object.entries(surfaceRelationships)) {
      const parent=colors[relation.parent];
      put(name,relation.scale===undefined?lift(parent,relation.strength):atLuminance(luminance(parent)*relation.scale));
    }
    put('surface-overlay',colors['surface-raised']);
    put('footer',colors.header);put('sidebar',colors.surface);
    put('hover-bg',lift(colors.bg,.18,.023));put('active-bg',lift(colors.bg,.28,.045));
    put('border',composite(foreground(colors.bg),colors.bg,.22));
    put('border-strong',foreground(colors.bg));
    const overlayParents=[colors.bg,colors.surface,colors['surface-raised']];
    const boundaryCandidates=[[0,0,0],[255,255,255]];
    boundaryCandidates.sort((a,b)=>Math.min(...overlayParents.map(bg=>contrast(b,bg)))-Math.min(...overlayParents.map(bg=>contrast(a,bg))));
    put('overlay-border',boundaryCandidates[0]);
    const surface=(name,offset,c=.012)=>put(name,color(clamp(l+offset,.12,.99),c,h));
    put('primary',color(.56+.08*level/100,.16,h));put('primary-hover',color(.585+.08*level/100,.16,h));put('primary-active',color(.535+.08*level/100,.16,h));surface('primary-soft',.035,.04);
    function ink(bg,hue) {
      const candidates=[color(.12,.04,hue),color(.99,.005,hue)];
      const selected=candidates.sort((a,b)=>contrast(b,bg)-contrast(a,bg))[0];
      return contrast(selected,bg)>=4.5?selected:foreground(bg);
    }
    put('input-border',foreground(colors['input-bg']));
    for(const [name,hue] of Object.entries({success:145,warning:80,danger:25,info:250,neutral:h,moderator:300,administrator:265})) {
      const bg=color(clamp(l+.025,.12,.99),.045,hue);
      put(name,ink(colors.surface,hue));tokens[`--badge-${name}-bg`]=hex(bg);tokens[`--badge-${name}-text`]=hex(ink(bg,hue));
    }
    put('danger-foreground',foreground(colors.danger));
    put('range-thumb-fill',color(clamp(l+.025,.12,.99),.13,h));
    put('range-boundary-light',[255,255,255]);
    put('range-boundary-dark',[0,0,0]);
    put('range-track-border',foreground(colors['surface-raised']));
    put('range-track-active',foreground(colors['surface-raised']));
    put('range-track-inactive',foreground(colors['surface-raised'])[0]===0?[255,255,255]:[0,0,0]);
    const hueTrack=color(.72,.12,h);
    const brightnessTrack=background(h,level,chroma);
    const chromaTrack=brightnessTrack;
    for(const [name,bg] of Object.entries({hue:hueTrack,brightness:brightnessTrack,chroma:chromaTrack})) {
      const edge=foreground(bg);
      put(name+'-thumb-border',edge);
      put(name+'-thumb-inner-border',edge[0]===0?[255,255,255]:[0,0,0]);
    }
    tokens['--range-hue-spectrum']='linear-gradient(to right,'+Array.from({length:13},(_,i)=>hex(color(.72,.12,i*30))+' '+(i/12*100)+'%').join(',')+')';
    tokens['--range-brightness-spectrum']='linear-gradient(to right,'+Array.from({length:11},(_,i)=>hex(background(h,i*10,chroma))+' '+(i*10)+'%').join(',')+')';
    tokens['--range-chroma-spectrum']='linear-gradient(to right,'+Array.from({length:11},(_,i)=>hex(background(h,level,i*10))+' '+(i*10)+'%').join(',')+')';
    function accentInk(background,target,chroma=.16,neighbor=null,goal=target,policy='accent') {
      return optimizer.chromatic(background,target,chroma,h,neighbor,goal,policy);
    }
    function secondary(background,ink=optimizer.neutral(background)) {
      const target=Math.min(contrastPolicies.secondary.target,contrast(ink,background));
      let low=0,high=1;
      for(let i=0;i<18;i++) {
        const mid=(low+high)/2;
        if(contrast(composite(ink,background,mid),background)>=target) high=mid; else low=mid;
      }
      const result=composite(ink,background,high);
      return contrast(result,background)>=4.5?result:ink;
    }
    const contextInk={};
    for(const [context,relation] of Object.entries(contextRelationships)) {
      const background=colors[relation.surface];
      const neighbor=relation.parent?contextInk[relation.parent]:null;
      const selected=composite(colors.primary,background,stateRelationships.selected.alpha);
      const hover=lift(background,stateRelationships.hover.strength,roleChroma(stateRelationships.hover.chroma));
      const button=lift(background,stateRelationships.button.strength,roleChroma(stateRelationships.button.chroma));
      const active=lift(background,stateRelationships.active.strength,roleChroma(stateRelationships.active.chroma));
      const baseInk=optimizer.neutral(background,neighbor);
      contextInk[context]=baseInk;
      const hoverInk=optimizer.neutral(hover,baseInk);
      const buttonInk=optimizer.neutral(button,baseInk);
      const selectedInk=accentInk(selected,contrastPolicies.accent.minimum,.16,baseInk,contrastPolicies.accent.target);
      put('active-bg-'+context,active);put('active-text-'+context,optimizer.neutral(active,baseInk));
      put('logo-text-'+context,accentInk(background,contrastPolicies.accent.minimum,.18,baseInk,contrastPolicies.accent.target));
      put('link-text-'+context,accentInk(background,contrastPolicies.accent.minimum,.14,baseInk,contrastPolicies.accent.target));
      for(const [name,hue] of Object.entries({success:145,warning:80,danger:25,info:250})) put(name+'-text-'+context,ink(background,hue));
      put('danger-foreground-'+context,foreground(colors['danger-text-'+context]));
      put('muted-'+context,secondary(background,baseInk));
      put('text-'+context,baseInk);
      put('focus-'+context,accentInk(background,contrastPolicies.focus.minimum,.04,baseInk,contrastPolicies.focus.target,'focus'));
      const scrollbarTrack=lift(background,.06);
      put('scrollbar-track-'+context,scrollbarTrack);
      put('scrollbar-thumb-'+context,accentInk(scrollbarTrack,contrastPolicies.scrollbar.minimum,.025,baseInk,contrastPolicies.scrollbar.target,'scrollbar'));
      put('scrollbar-thumb-hover-'+context,accentInk(scrollbarTrack,contrastPolicies.scrollbarHover.minimum,.04,baseInk,contrastPolicies.scrollbarHover.target,'scrollbarHover'));
      put('hover-muted-'+context,secondary(hover,hoverInk));
      put('button-muted-'+context,secondary(button,buttonInk));
      put('selection-muted-'+context,secondary(selected,selectedInk));
      put('hover-bg-'+context,hover);put('hover-text-'+context,hoverInk);
      put('button-bg-'+context,button);put('button-text-'+context,buttonInk);
      put('control-border-'+context,accentInk(background,contrastPolicies.boundary.minimum,.015,buttonInk,contrastPolicies.boundary.target,'boundary'));
      put('divider-'+context,composite(baseInk,background,.22));
      put('accent-text-'+context,accentInk(background,contrastPolicies.accent.minimum,.16,baseInk,contrastPolicies.accent.target));
      put('accent-border-'+context,accentInk(background,contrastPolicies.boundary.minimum,.12,baseInk,contrastPolicies.boundary.target,'boundary'));
      put('selection-bg-'+context,selected);
      put('selection-text-'+context,selectedInk);
      put('selection-border-'+context,accentInk(background,contrastPolicies.boundary.minimum,.12,selectedInk,contrastPolicies.boundary.target,'boundary'));
      put('accent-text-hover-'+context,accentInk(hover,contrastPolicies.accent.minimum,.16,hoverInk,contrastPolicies.accent.target));
    }
    for(const [role,context] of Object.entries({text:'page','on-page':'page','on-surface':'surface','on-raised':'raised','on-input':'input','on-sunken':'sunken','on-soft':'soft','on-header':'header'})) put(role,contextInk[context]);
    const filledInputBackground=foreground(contextInk.input);
    put('input-filled-bg',filledInputBackground);
    put('input-filled-text',contrast(contextInk.input,filledInputBackground)>=contrastPolicies.text.minimum?contextInk.input:foreground(filledInputBackground));
    put('progress-track',colors['surface-sunken']);
    put('progress-fill',accentInk(colors['surface-sunken'],contrastPolicies.boundary.minimum,.12,contextInk.surface,contrastPolicies.boundary.target,'boundary'));
    put('progress-border',colors['control-border-surface']);
    put('danger-border',optimizer.chromatic(colors.surface,contrastPolicies.boundary.minimum,.12,25,contextInk.surface,contrastPolicies.boundary.target,'boundary'));
    for(const [state,offset] of Object.entries({bg:0,hover:.025,active:-.025})) {
      const background=color(.56+.08*level/100+offset,.16,25);
      put('danger-button-'+state,background);
      put('danger-button-'+(state==='bg'?'text':state+'-text'),foreground(background));
    }
    for(const name of ['success','warning','danger','info']) put(name,colors[name+'-text-page']);
    put('danger-foreground',colors['danger-foreground-page']);
    const actionInk=foreground(colors.primary);
    const actionStateInk=background=>contrast(actionInk,background)>=contrastPolicies.text.minimum?actionInk:foreground(background);
    put('primary-foreground',actionInk);
    put('on-primary-hover',actionStateInk(colors['primary-hover']));
    put('on-primary-active',actionStateInk(colors['primary-active']));
    const action=primaryAction(colors.primary);
    put('action-bg',action.background);put('action-text',action.foreground);
    put('action-hover',action.hover);put('action-hover-text',action.hoverForeground);
    put('action-active',action.active);put('action-active-text',action.activeForeground);
    const disabledAction=composite(action.background,colors.surface,.35);
    put('action-disabled-bg',disabledAction);put('action-disabled-text',foreground(disabledAction));
    put('hover-bg',colors['hover-bg-page']);
    put('on-hover',colors['hover-text-page']);
    put('focus',colors['focus-page']);
    put('muted',colors['muted-page']);

    put('selected-bg',colors['selection-bg-page']);
    put('selected-foreground',colors['selection-text-page']);
    put('link',colors['link-text-page']);put('link-hover',colors['link-text-page']);
    const aliases={'logo-text':'logo-text-page','active-text':'active-text-page','button-muted':'button-muted-page','hover-muted':'hover-muted-page','selection-muted':'selection-muted-page','scrollbar-track':'scrollbar-track-page','scrollbar-thumb':'scrollbar-thumb-page','scrollbar-thumb-hover':'scrollbar-thumb-hover-page','accent':'primary','accent-foreground':'primary-foreground','accent-muted':'primary-soft','accent-soft':'primary-soft','accent-border':'accent-border-page','primary-border':'accent-border','selected-border':'selection-border-page','accent-text':'accent-text-page','accent-bg':'primary','on-accent':'primary-foreground','accent-text-hover':'accent-text-hover-page','button-bg':'button-bg-page','button-text':'button-text-page','control-border':'control-border-page','divider':'divider-page','table-header':'surface-sunken','table-row-hover':'hover-bg','table-row-selected':'selected-bg','text-secondary':'muted','text-muted':'muted','default-hue-swatch':'primary'};
    semanticTokenResolver(tokens,aliases);
    tokens['--color-shadow']=`rgb(0 0 0 / ${.12+.12*(1-level/100)})`;
    tokens['--color-overlay']=`rgb(0 0 0 / ${.35+.2*(1-level/100)})`;
    tokens['--elevation-none']='none';
    tokens['--elevation-sm']='0 1px 2px var(--color-shadow),0 4px 12px var(--color-shadow)';
    tokens['--elevation-md']='0 2px 6px var(--color-shadow),0 8px 24px var(--color-shadow)';
    tokens['--elevation-lg']='0 4px 12px var(--color-shadow),0 12px 32px var(--color-shadow)';
    tokens['--shadow']='0 8px 28px var(--color-shadow)';tokens['--focus-ring']='0 0 0 0 var(--color-focus)';
    tokens['color-scheme']=luminance(colors.bg)>.179?'light':'dark';
    return tokens;
  }
  const paletteCache=new Map();
  function palette(hue,lightness,chroma=null) {
    const h=Number.isInteger(hue)&&hue>=0&&hue<=360?hue%360:221;
    const level=Number.isInteger(lightness)&&lightness>=0&&lightness<=100?lightness:100;
    const saturation=Number.isInteger(chroma)&&chroma>=0&&chroma<=100?chroma:defaultBackgroundChroma;
    const key=h+':'+level+':'+saturation;
    if(!paletteCache.has(key)) {
      if(paletteCache.size>=8) paletteCache.delete(paletteCache.keys().next().value);
      paletteCache.set(key,Object.freeze(buildPalette(h,level,saturation)));
    }
    return {...paletteCache.get(key)};
  }
  const integer=(value,max)=>Number.isInteger(value)&&value>=0&&value<=max;
  const validProfile=(p)=>p!==null&&typeof p==='object'&&!Array.isArray(p)&&Object.keys(p).length===4&&
    ['version','hue','chroma','brightness'].every(k=>Object.prototype.hasOwnProperty.call(p,k))&&
    p.version===1&&integer(p.hue,359)&&integer(p.chroma,100)&&integer(p.brightness,100);
  const validRgb=rgb=>Array.isArray(rgb)&&rgb.length===3&&[0,1,2].every(i=>integer(rgb[i],255));
  const validCoordinates=(h,b,c)=>integer(h,359)&&integer(b,100)&&integer(c,100);
  const safeFromHex=(value,hue=221)=>integer(hue,359)?fromHex(value,hue):null;
  const api=Object.freeze({
    palette:(h,b,c)=>validCoordinates(h,b,c)?palette(h,b,c):null,
    paletteForProfile:p=>validProfile(p)?palette(p.hue,p.brightness,p.chroma):null,
    backgroundHex:(h,b,c)=>validCoordinates(h,b,c)?hex(background(h,b,c)):null,
    fromHex:safeFromHex,
    profileFromHex:(value,hue=221)=>{
      const result=safeFromHex(value,hue);
      return result?{profile:{version:1,hue:result.hue,chroma:result.chroma,brightness:result.lightness},applied:result.applied}:null;
    },
    luminance:rgb=>validRgb(rgb)?luminance(rgb):null,
    contrast:(a,b)=>validRgb(a)&&validRgb(b)?contrast(a,b):null,
    foreground:rgb=>validRgb(rgb)?foreground(rgb):null,
    primaryAction:rgb=>validRgb(rgb)?primaryAction(rgb):null
  });
  if(typeof module!=='undefined'&&module.exports) module.exports=api;
  if(typeof window!=='undefined') window.GKRThemeColors=api;
})();
