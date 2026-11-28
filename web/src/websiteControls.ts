export const websiteControlDefaults={
 traffic_limits:{enabled:false,concurrent:300,per_ip:25,rate_kb:512},
 hotlink:{enabled:false,extensions:['jpg','jpeg','gif','png','js','css'],domains:[],allow_empty:true,status:403},
 compression:{enabled:false,level:6,min_bytes:1024},
 static_cache:{enabled:false,seconds:3600},
};
// Opening a tab must not change a website, block its certificate application,
// or publish disabled defaults over inherited/historical behavior.
export function omitUnchangedControlDefaults<T extends Record<string,unknown>>(value:T,original:Record<string,unknown>):T{
 const out={...value};
 for(const [key,defaults]of Object.entries(websiteControlDefaults)){
  if(original[key]==null&&JSON.stringify(out[key])===JSON.stringify(defaults))delete out[key];
 }
 if(!original.denied_paths&&Array.isArray(out.denied_paths)&&!out.denied_paths.length)delete out.denied_paths;
 return out;
}
