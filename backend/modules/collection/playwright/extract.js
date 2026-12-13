({maxNodes,maxElements,maxText,maxHtml,maxDom}) => {
    const tick=()=>{try{const n=performance.now();return Number.isFinite(n)?n:0}catch{return 0}};
    let begin=tick();
    // Values typed into controls, cookies and storage are intentionally never extracted.
    const fullText = document.body?.innerText || '';
    const text = fullText.slice(0,maxText);
    const textMs=Math.max(0,tick()-begin);begin=tick();
    const attrs = node => Object.fromEntries(['id','class','name','type','href','src','action','method',
        'role','aria-label','placeholder','title','content','charset'].flatMap(k =>
        node.hasAttribute(k) ? [[k,node.getAttribute(k).slice(0,2048)]] : []));
    const list = (selector,extra) => {
        const result=[];
        for (const n of document.querySelectorAll(selector)) {
            if(result.length>=maxElements) break;
            result.push({tag:n.tagName.toLowerCase(),...attrs(n),...(extra?extra(n):{})});
        }
        return result;
    };
    const nodes=[];
    const walker=document.createTreeWalker(document.documentElement,NodeFilter.SHOW_ELEMENT);
    let node=walker.currentNode;
    while(node && nodes.length<maxNodes) {
        nodes.push({tag:node.tagName.toLowerCase(),attributes:attrs(node),
                    children:node.children.length});
        node=walker.nextNode();
    }
    const tooManyNodes=document.getElementsByTagName('*').length>maxNodes;
    let domMs=Math.max(0,tick()-begin);begin=tick();
    const clone=tooManyNodes?null:document.documentElement.cloneNode(true);
    for (const n of (clone?clone.querySelectorAll('input,textarea,option'):[])) {
        n.removeAttribute('value');
        if(n.tagName==='TEXTAREA') n.textContent='';
        if(n.tagName==='OPTION') n.removeAttribute('selected');
    }
    const html=clone?'<!DOCTYPE html>\n'+clone.outerHTML:null;
    const htmlMs=Math.max(0,tick()-begin);begin=tick();
    const dom={title:document.title.slice(0,4096),meta:list('meta'),forms:list('form'),
             inputs:list('input,textarea,select'),links:list('a',n=>({text:n.innerText.slice(0,512)})),
             buttons:list('button',n=>({text:n.innerText.slice(0,512)})),iframes:list('iframe'),
             visible_text:text,structure:nodes,
             truncated:!!node || fullText.length>maxText};
    const domSize=JSON.stringify(dom).length;
    domMs+=Math.max(0,tick()-begin);
    const paints=performance.getEntriesByType('paint');
    const fcp=paints.find(entry=>entry.name==='first-contentful-paint');
    const loaderSelector='[aria-busy="true"],[role="progressbar"],.spinner,.loading,.loader';
    const loaderIndicatorCount=Array.from(document.querySelectorAll(loaderSelector)).filter(element=>{
        try {const rect=element.getBoundingClientRect(),style=getComputedStyle(element);
             return rect.width>0&&rect.height>0&&style.display!=='none'&&style.visibility!=='hidden'&&Number(style.opacity)!==0}
        catch{return false}
    }).length;
    const renderProbe={visible_text_length:fullText.length,
        dom_node_count:document.getElementsByTagName('*').length,
        loader_indicator_count:loaderIndicatorCount,
        ready_state:document.readyState,
        first_contentful_paint_ms:fcp && Number.isFinite(fcp.startTime)?fcp.startTime:null,
        extracted_at_ms:tick()};
    return {html:html && html.length<=maxHtml?html:null,
            dom:domSize<=maxDom?dom:null,text,truncated:dom.truncated,
            render_probe:renderProbe,
            timings_ms:{html_extraction_ms:htmlMs,dom_extraction_ms:domMs,text_extraction_ms:textMs}};
}
