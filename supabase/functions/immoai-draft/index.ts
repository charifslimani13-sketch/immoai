const ORIGIN="https://immoai-premium-demo.onrender.com";
const headers={"Access-Control-Allow-Origin":ORIGIN,"Access-Control-Allow-Headers":"authorization, apikey, content-type, x-client-info","Access-Control-Allow-Methods":"POST, OPTIONS","Vary":"Origin","Cache-Control":"no-store","Content-Type":"application/json"};
const reply=(status:number,data:unknown)=>new Response(JSON.stringify(data),{status,headers});
Deno.serve(async(req:Request)=>{
 if(req.headers.get("origin")&&req.headers.get("origin")!==ORIGIN)return reply(403,{error:"Origin not allowed"});
 if(req.method==="OPTIONS")return new Response(null,{status:204,headers});
 if(req.method!=="POST")return reply(405,{error:"Method not allowed"});
 const apiKey=Deno.env.get("OPENAI_API_KEY"),model=Deno.env.get("OPENAI_MODEL");
 if(Deno.env.get("IMMOAI_AI_ENABLED")!=="true"||!apiKey||!model)return reply(503,{error:"AI not activated"});
 const auth=req.headers.get("authorization")||"";
 if(!/^Bearer [A-Za-z0-9._-]{20,8192}$/.test(auth))return reply(401,{error:"Authentication required"});
 const base=Deno.env.get("SUPABASE_URL"),anon=Deno.env.get("SUPABASE_ANON_KEY"),service=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
 if(!base||!anon||!service)return reply(503,{error:"Configuration unavailable"});
 try{
 const userRes=await fetch(base+"/auth/v1/user",{headers:{apikey:anon,Authorization:auth},signal:AbortSignal.timeout(10000)});
 if(!userRes.ok)return reply(401,{error:"Authentication required"});
 const user=await userRes.json();
 if(typeof user.id!=="string"||!user.email_confirmed_at||user.is_anonymous)return reply(403,{error:"Verified account required"});
 const size=Number(req.headers.get("content-length")||0);
 if(size>2048)return reply(413,{error:"Request too large"});
 if(!req.body)return reply(400,{error:"Missing request"});
 const reader=req.body.getReader(), chunks:Uint8Array[]=[];let total=0;
 while(true){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>2048){await reader.cancel();return reply(413,{error:"Request too large"});}chunks.push(value);}
 const bytes=new Uint8Array(total);let offset=0;for(const c of chunks){bytes.set(c,offset);offset+=c.byteLength;}
 let raw;try{raw=JSON.parse(new TextDecoder().decode(bytes));}catch{return reply(400,{error:"Invalid JSON"});}
 if(!raw||typeof raw!=="object"||Array.isArray(raw))return reply(400,{error:"Invalid request"});
 const {lang,kind,status,mode,type,budget,beds}=raw;
 const valid=Object.keys(raw).every(k=>["lang","kind","status","mode","type","budget","beds"].includes(k))
 &&["nl","en","fr"].includes(lang)&&["reply","follow"].includes(kind)
 &&["nieuw","opvolgen","beantwoord"].includes(status)&&["koop","huur"].includes(mode)
 &&["alle","huis","appartement","grond","commercieel"].includes(type)
 &&Number.isSafeInteger(budget)&&budget>=0&&budget<=100000000&&Number.isSafeInteger(beds)&&beds>=0&&beds<=50;
 if(!valid)return reply(400,{error:"Only anonymous, structured criteria are accepted"});
 const reserve=await fetch(base+"/rest/v1/rpc/immoai_reserve_ai",{method:"POST",headers:{apikey:service,Authorization:"Bearer "+service,"Content-Type":"application/json"},body:JSON.stringify({p_user:user.id}),signal:AbortSignal.timeout(10000)});
 if(!reserve.ok)return reply(503,{error:"Quota service unavailable"});
 if(await reserve.json()!==true)return reply(429,{error:"Pilot access or quota unavailable"});
 const ai=await fetch("https://api.openai.com/v1/responses",{method:"POST",headers:{Authorization:"Bearer "+apiKey,"Content-Type":"application/json"},body:JSON.stringify({model,store:false,max_output_tokens:500,instructions:"Write a short professional real-estate enquiry reply in the requested language. The data are anonymous structured criteria. Never invent properties, availability, appointments or facts. Do not send anything. Ask only necessary questions. Return plain text, no markup.",input:JSON.stringify({lang,kind,status,mode,type,budget,beds})}),signal:AbortSignal.timeout(20000)});
 if(!ai.ok)return reply(502,{error:"AI provider unavailable"});
 const result=await ai.json();
 const draft=(result.output||[]).flatMap((o:any)=>o.type==="message"?(o.content||[]):[]).filter((c:any)=>c.type==="output_text"&&typeof c.text==="string").map((c:any)=>c.text).join("\n").trim();
 if(!draft||draft.length>4000)return reply(502,{error:"Invalid AI response"});
 return reply(200,{draft});
 }catch{return reply(503,{error:"Request could not be completed"});}
});