({maxNodes,maxElements,maxText,maxHtml}) => {
    const failed=new Set();
    const safe=(stage,fn,fallback)=>{try{return fn()}catch{failed.add(stage);return fallback}};
    const tick=()=>safe('rendering',()=>{const n=performance.now();return Number.isFinite(n)?n:0},0);
    const fullText=safe('text',()=>document.body?.innerText||'',null);
    const text=fullText===null?null:fullText.slice(0,maxText);
    const attrs=node=>Object.fromEntries(['id','class','name','type','href','src','action','method',
        'role','aria-label','placeholder','title','content','charset'].flatMap(k=>
        safe('dom',()=>node.hasAttribute(k)?[[k,node.getAttribute(k).slice(0,2048)]]:[],[])));
    const list=(selector,extra)=>safe('dom',()=>{
        const result=[];
        for(const node of document.querySelectorAll(selector)){
            if(result.length>=maxElements)break;
            result.push({tag:node.tagName.toLowerCase(),...attrs(node),
                ...(extra?safe('dom',()=>extra(node),{}):{})});
        }
        return result;
    },[]);
    const nodes=[];
    const walker=safe('dom',()=>document.createTreeWalker(document.documentElement,NodeFilter.SHOW_ELEMENT),null);
    let cursor=walker?safe('dom',()=>walker.currentNode,null):null;
    while(cursor&&nodes.length<maxNodes){
        nodes.push({tag:safe('dom',()=>cursor.tagName.toLowerCase(),'unknown'),
            attributes:attrs(cursor),children:safe('dom',()=>cursor.children.length,0)});
        cursor=safe('dom',()=>walker.nextNode(),null);
    }
    const truncated=!!cursor||(fullText!==null&&fullText.length>maxText);
    const dom={title:safe('dom',()=>document.title.slice(0,4096),''),meta:list('meta'),forms:list('form'),
        inputs:list('input,textarea,select'),links:list('a',node=>({text:safe('dom',()=>node.innerText.slice(0,512),'')})),
        buttons:list('button',node=>({text:safe('dom',()=>node.innerText.slice(0,512),'')})),
        iframes:list('iframe'),visible_text:text,structure:nodes,truncated};
    const domSize=safe('serialization',()=>JSON.stringify(dom).length,Number.MAX_SAFE_INTEGER);
    const html=safe('html',()=>{
        const root=document.documentElement;
        return root?('<!DOCTYPE html>\n'+root.outerHTML).slice(0,maxHtml+1):null;
    },null);
    const renderProbe={visible_text_length:fullText===null?null:fullText.length,
        dom_node_count:safe('rendering',()=>document.getElementsByTagName('*').length,nodes.length),
        loader_indicator_count:safe('rendering',()=>Array.from(document.querySelectorAll(
            '[aria-busy="true"],[role="progressbar"],.spinner,.loading,.loader')).filter(element=>{
                try{const rect=element.getBoundingClientRect(),style=getComputedStyle(element);
                    return rect.width>0&&rect.height>0&&style.display!=='none'&&
                        style.visibility!=='hidden'&&Number(style.opacity)!==0}catch{return false}
            }).length,0),
        ready_state:safe('rendering',()=>document.readyState,null),
        first_contentful_paint_ms:safe('rendering',()=>{
            const entry=performance.getEntriesByType('paint').find(item=>item.name==='first-contentful-paint');
            return entry&&Number.isFinite(entry.startTime)?entry.startTime:null;
        },null)};
    return {html,dom,dom_size:domSize,text,render_probe:renderProbe,
        extraction_failures:Array.from(failed),
        timings_ms:{html_extraction_ms:0,dom_extraction_ms:0,text_extraction_ms:0}};
}
