"""Bounded PNG validation and evidence indicators; never changes capture/human labels."""
import struct
import zlib
import math
from io import BytesIO
from pathlib import Path


def _decode_png(data,max_width,max_height,*,reconstruct=True):
    if data[:8]!=b'\x89PNG\r\n\x1a\n':return False,None
    offset=8;payload=bytearray();width=height=channels=None;ended=False
    try:
        while offset<len(data):
            length=struct.unpack_from('>I',data,offset)[0];kind=data[offset+4:offset+8]
            if offset+12+length>len(data):return False,None
            body=data[offset+8:offset+8+length]
            crc=struct.unpack_from('>I',data,offset+8+length)[0]
            if zlib.crc32(kind+body)&0xffffffff!=crc:return False,None
            if offset==8 and kind!=b'IHDR':return False,None
            if kind==b'IHDR':
                width,height,depth,color,compression,filtering,interlace=struct.unpack('>IIBBBBB',body)
                if not (0<width<=max_width and 0<height<=max_height) or depth!=8 or color not in (2,6) or compression or filtering or interlace:return False,None
                channels=3 if color==2 else 4
            elif kind==b'IDAT':payload.extend(body)
            elif kind==b'IEND':ended=length==0;break
            offset+=length+12
        if not ended or not channels:return False,None
        expected=height*(1+width*channels)
        decoder=zlib.decompressobj();raw=decoder.decompress(payload,expected+1)
        if len(raw)!=expected or not decoder.eof or decoder.unused_data:return False,None
        stride=width*channels;filter_stride=stride+1
        if any(value>4 for value in raw[::filter_stride]):return False,None
        rows=_unfilter_png_rows(width,height,channels,raw) if reconstruct else None
        return True,(width,height,channels,rows,bytes(payload),raw)
    except (ValueError,struct.error,zlib.error,IndexError):return False,None


def _unfilter_png_rows(width,height,channels,raw):
    stride=width*channels;rows=[];prior=bytearray(stride);source=0
    for _ in range(height):
        filter_type=raw[source];source+=1
        row=bytearray(raw[source:source+stride]);source+=stride
        for i in range(stride):
            left=row[i-channels] if i>=channels else 0
            up=prior[i]
            upper_left=prior[i-channels] if i>=channels else 0
            if filter_type==1:row[i]=(row[i]+left)&255
            elif filter_type==2:row[i]=(row[i]+up)&255
            elif filter_type==3:row[i]=(row[i]+((left+up)//2))&255
            elif filter_type==4:
                p=left+up-upper_left;pa=abs(p-left);pb=abs(p-up);pc=abs(p-upper_left)
                predictor=left if pa<=pb and pa<=pc else up if pb<=pc else upper_left
                row[i]=(row[i]+predictor)&255
        rows.append(row);prior=row
    return rows


def _pixel_diagnostics(width,height,channels,rows,*,expected_width,expected_height,missing=False):
    # Spatial sampling bounds statistics work; PNG dimensions are separately capped by config.
    step_x=max(1,width//96);step_y=max(1,height//54)
    xs=range(0,width,step_x);ys=range(0,height,step_y)
    sampled=[]
    for y in ys:
        source=rows[y];row=bytearray()
        for x in xs:
            pos=x*channels;row.extend(source[pos:pos+channels])
        sampled.append(row)
    return _pixel_statistics(len(xs),len(ys),channels,sampled,image_width=width,image_height=height,
        expected_width=expected_width,expected_height=expected_height,missing=missing)


def _pixel_statistics(width,height,channels,rows,*,image_width,image_height,expected_width,expected_height,missing=False):
    lumas=[];colors=[]
    for row in rows:
        for x in range(width):
            pos=x*channels;r,g,b=row[pos],row[pos+1],row[pos+2]
            if channels==4 and row[pos+3]<255:
                alpha=row[pos+3];r=(r*alpha+255*(255-alpha))//255;g=(g*alpha+255*(255-alpha))//255;b=(b*alpha+255*(255-alpha))//255
            lumas.append((299*r+587*g+114*b)//1000)
            colors.append((r>>3,g>>3,b>>3))
    count=max(1,len(lumas));white=sum(v>=245 for v in lumas)/count;black=sum(v<=10 for v in lumas)/count
    mean=sum(lumas)/count;variance=max(0.,sum(v*v for v in lumas)/count-mean*mean)
    histogram=[0]*256
    for value in lumas:histogram[value]+=1
    entropy=0.
    for n in histogram:
        if n:
            p=n/count;entropy-=p*math.log2(p)
    color_counts={}
    for color in colors:color_counts[color]=color_counts.get(color,0)+1
    dominant=max(color_counts.values())/count
    # Compute edge density on the same bounded grid; count each sampled neighbor once.
    edges=possible=0
    for row in rows:
        previous=None
        for x in range(width):
            pos=x*channels;r,g,b=row[pos],row[pos+1],row[pos+2]
            current=(299*r+587*g+114*b)//1000
            if previous is not None:
                possible+=1;edges+=abs(current-previous)>=12
            previous=current
    for yi in range(1,height):
        upper=rows[yi-1];lower=rows[yi]
        for x in range(width):
            a=x*channels;v=(299*upper[a]+587*upper[a+1]+114*upper[a+2])//1000
            w=(299*lower[a]+587*lower[a+1]+114*lower[a+2])//1000
            possible+=1;edges+=abs(v-w)>=12
    edge_density=edges/max(1,possible)
    near_blank=white>=.985 or black>=.985 or (dominant>=.995 and variance<=4.0 and edge_density<.005)
    low_detail=near_blank or (variance<=36.0 and entropy<=1.5 and edge_density<.01)
    return {
        'image_valid':True,'image_width':image_width,'image_height':image_height,
        'image_variance':round(variance,3),'near_white_ratio':round(white,6),
        'near_black_ratio':round(black,6),'dominant_color_ratio':round(dominant,6),
        'edge_density':round(edge_density,6),'entropy_bits':round(entropy,4),
        'screenshot_near_blank':bool(near_blank),'screenshot_low_detail':bool(low_detail),
        'screenshot_missing':bool(missing),
        'screenshot_dimensions_unusual':bool(image_width!=expected_width or image_height!=expected_height),
    }


def _empty_image_diagnostics(missing):
    return {'image_valid':False,'image_width':None,'image_height':None,
        'image_variance':None,'near_white_ratio':None,'near_black_ratio':None,
        'dominant_color_ratio':None,'edge_density':None,'entropy_bits':None,
        'screenshot_near_blank':False,'screenshot_low_detail':False,
        'screenshot_missing':bool(missing),'screenshot_dimensions_unusual':False}


def _pillow_analysis(data,max_width,max_height,*,expected_width,expected_height,missing):
    """Use Pillow's native PNG decoder when installed; stdlib remains the fallback."""
    try:
        from PIL import Image
    except ImportError:return None
    offset=8;width=height=channels=None;payload_bytes=0;ended=False
    if data[:8]!=b'\x89PNG\r\n\x1a\n':return False,None,_empty_image_diagnostics(missing)
    try:
        while offset<len(data):
            length=struct.unpack_from('>I',data,offset)[0];kind=data[offset+4:offset+8]
            if offset+12+length>len(data):return False,None,_empty_image_diagnostics(missing)
            body=data[offset+8:offset+8+length]
            crc=struct.unpack_from('>I',data,offset+8+length)[0]
            if zlib.crc32(kind+body)&0xffffffff!=crc:return False,None,_empty_image_diagnostics(missing)
            if offset==8 and kind!=b'IHDR':return False,None,_empty_image_diagnostics(missing)
            if kind==b'IHDR':
                width,height,depth,color,compression,filtering,interlace=struct.unpack('>IIBBBBB',body)
                if not (0<width<=max_width and 0<height<=max_height) or depth!=8 or color not in (2,6) or compression or filtering or interlace:
                    return False,None,_empty_image_diagnostics(missing)
                channels=3 if color==2 else 4
            elif kind==b'IDAT':payload_bytes+=length
            elif kind==b'IEND':ended=length==0;break
            offset+=length+12
        if not ended or not channels or payload_bytes<=0:return False,None,_empty_image_diagnostics(missing)
        with Image.open(BytesIO(data)) as image:
            image.load()
            if image.size!=(width,height):return False,None,_empty_image_diagnostics(missing)
            image=image.convert('RGBA' if channels==4 else 'RGB')
            step_x=max(1,width//96);step_y=max(1,height//54)
            sample_width=len(range(0,width,step_x));sample_height=len(range(0,height,step_y))
            resampling=getattr(Image,'Resampling',Image).BOX
            sample=image.resize((sample_width,sample_height),resample=resampling)
            raw=sample.tobytes();stride=sample_width*channels
            rows=[memoryview(raw)[y*stride:(y+1)*stride] for y in range(sample_height)]
        image_diag=_pixel_statistics(sample_width,sample_height,channels,rows,
            image_width=width,image_height=height,expected_width=expected_width,
            expected_height=expected_height,missing=missing)
        return True,payload_bytes<width*height*.02,image_diag
    except (ValueError,struct.error,zlib.error,IndexError,OSError,Image.DecompressionBombError):
        return False,None,_empty_image_diagnostics(missing)


def _analyze_screenshot(data,max_width,max_height,*,expected_width=None,expected_height=None,missing=False):
    expected_width=expected_width or max_width;expected_height=expected_height or max_height
    if data:
        fast=_pillow_analysis(data,max_width,max_height,expected_width=expected_width,
                              expected_height=expected_height,missing=missing)
        if fast is not None:return fast
    valid,decoded=_decode_png(data,max_width,max_height) if data else (False,None)
    if not valid:
        return False,None,_empty_image_diagnostics(missing)
    width,height,channels,rows,payload,_raw=decoded
    image_diag=_pixel_diagnostics(width,height,channels,rows,expected_width=expected_width,
                                  expected_height=expected_height,missing=missing)
    return True,len(payload)<width*height*.02,image_diag


def screenshot_diagnostics(data,max_width,max_height,*,expected_width=None,expected_height=None,missing=False):
    return _analyze_screenshot(data,max_width,max_height,expected_width=expected_width,
                               expected_height=expected_height,missing=missing)[2]


def png_quality(data,max_width,max_height):
    valid,low_detail,_image_diag=_analyze_screenshot(data,max_width,max_height)
    # Legacy hint is retained for CQF compatibility; Screenshot Diagnostics is independent.
    return valid,low_detail


def evidence_quality(bundle,result,config):
    available={name:bool(bundle.sizes.get(file,0)) for name,file in
        [('html_available','page.html'),('dom_available','dom.json'),('text_available','text.txt'),('screenshot_available','screenshot.png')]}
    valid=False;low_detail=None;image_diag=screenshot_diagnostics(None,config['viewport_width'],config['viewport_height'],missing=not available['screenshot_available'])
    if available['screenshot_available']:
        try:
            with Path(bundle.files['screenshot.png']).open('rb') as stream:data=stream.read(config['max_screenshot_bytes']+1)
            if len(data)<=config['max_screenshot_bytes']:
                valid,low_detail,image_diag=_analyze_screenshot(data,config['viewport_width'],config['viewport_height'],
                    expected_width=config['viewport_width'],expected_height=config['viewport_height'])
        except OSError:pass
    core=[key for key in result['errors'] if key not in ('resources','cleanup')]
    core_failure=bool(core or not result.get('navigation_success',False) or not valid or not available['html_available'] or not available['dom_available'])
    resources=bool(result['errors'].get('resources'))
    return dict(available,screenshot_valid=valid,screenshot_diagnostics=image_diag,
        likely_blank_screenshot=bool(low_detail and not result['review_ready']) if valid else None,
        blank_heuristic='low_png_detail_without_visible_text',core_errors=core,
        core_evidence_failure=core_failure,resource_failure=resources,
        optional_resource_failure=resources and not core_failure)
