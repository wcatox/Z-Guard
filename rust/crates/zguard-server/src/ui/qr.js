/* Offline pure-JS QR Code encoder (Byte mode, ECC-L, versions 1..20) */
function drawQR(canvas, text){
  const data = new TextEncoder().encode(text);
  const VERS = [
    [1,26,7,1,19,0,0],[2,44,10,1,34,0,0],[3,70,15,1,55,0,0],[4,100,20,1,80,0,0],[5,134,26,1,108,0,0],
    [6,172,18,2,68,0,0],[7,196,20,2,78,0,0],[8,242,24,2,97,0,0],[9,292,30,2,116,0,0],[10,346,18,2,68,2,69],
    [11,404,20,4,81,0,0],[12,466,24,2,92,2,93],[13,532,26,4,107,0,0],[14,581,30,3,115,1,116],[15,655,22,5,87,1,88],
    [16,733,24,5,98,1,99],[17,815,28,1,107,5,108],[18,901,30,5,120,1,121],[19,991,28,3,113,4,114],[20,1085,28,3,107,5,108]
  ];
  let spec = null;
  for(const v of VERS){
    const capBits = (v[3]*v[4] + v[5]*v[6]) * 8;
    const hdrBits = 4 + (v[0] < 10 ? 8 : 16);
    if(hdrBits + data.length * 8 <= capBits){ spec = v; break; }
  }
  if(!spec){ const ctx=canvas.getContext('2d'); canvas.width=240; canvas.height=40; ctx.fillText('Ссылка слишком длинная',10,24); return; }
  const [ver, totalCw, ecLen, g1b, g1d, g2b, g2d] = spec;
  const totalDataCw = g1b*g1d + g2b*g2d;
  const bits = [];
  const pushBits = (val, n) => { for(let i=n-1;i>=0;i--) bits.push((val>>i)&1); };
  pushBits(4, 4);
  pushBits(data.length, ver < 10 ? 8 : 16);
  for(const b of data) pushBits(b, 8);
  const maxBits = totalDataCw * 8;
  for(let i=0;i<4 && bits.length<maxBits;i++) bits.push(0);
  while(bits.length % 8) bits.push(0);
  const dataCw = [];
  for(let i=0;i<bits.length;i+=8){
    let v=0; for(let j=0;j<8;j++) v=(v<<1)|bits[i+j]; dataCw.push(v);
  }
  for(let i=0; dataCw.length<totalDataCw; i++) dataCw.push(i%2===0 ? 0xEC : 0x11);

  const GF_EXP = new Uint8Array(512), GF_LOG = new Uint8Array(256);
  let x = 1;
  for(let i=0;i<255;i++){ GF_EXP[i]=x; GF_LOG[x]=i; x<<=1; if(x&256) x^=0x11D; }
  for(let i=255;i<512;i++) GF_EXP[i]=GF_EXP[i-255];
  const gfMul = (a,b) => (a===0||b===0)?0:GF_EXP[GF_LOG[a]+GF_LOG[b]];
  let poly = [1];
  for(let i=0;i<ecLen;i++){
    const next = new Array(poly.length+1).fill(0);
    for(let j=0;j<poly.length;j++){ next[j]^=poly[j]; next[j+1]^=gfMul(poly[j],GF_EXP[i]); }
    poly = next;
  }
  const rsEncode = block => {
    const res = new Uint8Array(block.length + ecLen); res.set(block);
    for(let i=0;i<block.length;i++){
      const factor = res[i]; if(!factor) continue;
      for(let j=0;j<poly.length;j++) res[i+j] ^= gfMul(poly[j], factor);
    }
    return res.slice(block.length);
  };

  const blocks = [], ecs = [];
  let off = 0;
  for(let i=0;i<g1b;i++){ const b=dataCw.slice(off, off+g1d); off+=g1d; blocks.push(b); ecs.push(rsEncode(b)); }
  for(let i=0;i<g2b;i++){ const b=dataCw.slice(off, off+g2d); off+=g2d; blocks.push(b); ecs.push(rsEncode(b)); }
  const codewords = [];
  const maxD = Math.max(g1d, g2d);
  for(let i=0;i<maxD;i++) for(const b of blocks) if(i<b.length) codewords.push(b[i]);
  for(let i=0;i<ecLen;i++) for(const e of ecs) codewords.push(e[i]);

  const sz = ver * 4 + 17;
  const mat = Array.from({length:sz}, () => new Int8Array(sz).fill(-1));
  const res = Array.from({length:sz}, () => new Uint8Array(sz));
  const setFunc = (r,c,v) => { mat[r][c]=v?1:0; res[r][c]=1; };
  const finder = (r0,c0) => {
    for(let r=-1;r<=7;r++) for(let c=-1;c<=7;c++){
      const rr=r0+r, cc=c0+c; if(rr<0||rr>=sz||cc<0||cc>=sz) continue;
      const v=(r>=0&&r<=6&&(c===0||c===6))||(c>=0&&c<=6&&(r===0||r===6))||(r>=2&&r<=4&&c>=2&&c<=4);
      setFunc(rr,cc,v?1:0);
    }
  };
  finder(0,0); finder(0,sz-7); finder(sz-7,0);
  const ALIGN = [[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50],[6,30,54],[6,32,58],[6,34,62],[6,26,46,66],[6,26,48,70],[6,26,50,74],[6,30,54,78],[6,30,56,82],[6,30,58,86],[6,34,62,90]];
  const ap = ALIGN[ver-1];
  for(const r of ap) for(const c of ap){
    if(res[r][c]) continue;
    for(let dr=-2;dr<=2;dr++) for(let dc=-2;dc<=2;dc++){
      setFunc(r+dr,c+dc,(Math.abs(dr)===2||Math.abs(dc)===2||(dr===0&&dc===0))?1:0);
    }
  }
  for(let i=8;i<sz-8;i++){ if(!res[6][i]) setFunc(6,i,i%2===0); if(!res[i][6]) setFunc(i,6,i%2===0); }
  setFunc(sz-8,8,1);
  for(let i=0;i<9;i++){ if(i!==6){ if(!res[8][i]) setFunc(8,i,0); if(!res[i][8]) setFunc(i,8,0); } }
  for(let i=0;i<8;i++){ setFunc(8,sz-1-i,0); if(i<7) setFunc(sz-1-i,8,0); }
  if(ver>=7){
    let vinfo = ver << 12;
    let rem = vinfo;
    for(let i=17;i>=12;i--) if((rem>>i)&1) rem ^= 0x1F25 << (i-12);
    vinfo |= rem;
    for(let i=0;i<18;i++){
      const bit = (vinfo>>i)&1, a=Math.floor(i/3), b=sz-11+(i%3);
      setFunc(a,b,bit); setFunc(b,a,bit);
    }
  }

  let cwIdx=0, bitIdx=7, dir=-1, r=sz-1;
  for(let c=sz-1;c>0;c-=2){
    if(c===6) c--;
    while(r>=0 && r<sz){
      for(let dc=0;dc<2;dc++){
        const cc=c-dc;
        if(!res[r][cc]){
          let bit=0;
          if(cwIdx<codewords.length){
            bit=(codewords[cwIdx]>>bitIdx)&1;
            if(--bitIdx<0){ bitIdx=7; cwIdx++; }
          }
          mat[r][cc]=bit ^ (((r+cc)%2===0)?1:0);
        }
      }
      r+=dir;
    }
    dir=-dir; r+=dir;
  }

  const fmt = 0x77C4;
  for(let i=0;i<15;i++){
    const b=(fmt>>i)&1;
    if(i<6) mat[i][8]=b; else if(i<8) mat[i+1][8]=b; else mat[sz-15+i][8]=b;
    if(i<8) mat[8][sz-1-i]=b; else if(i<9) mat[8][15-i]=b; else mat[8][14-i]=b;
  }

  const scale = sz <= 45 ? 4 : 3;
  canvas.width = sz * scale; canvas.height = sz * scale;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#FFFFFF'; ctx.fillRect(0,0,canvas.width,canvas.height);
  ctx.fillStyle = '#0C0D0F';
  for(let y=0;y<sz;y++) for(let x=0;x<sz;x++) if(mat[y][x]===1) ctx.fillRect(x*scale,y*scale,scale,scale);
}
