'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs'),vm=require('node:vm');
const callbacks={};
const input={value:'test-login-password'}; const csrf={value:'old'};
const error={hidden:true,textContent:''}; const submit={disabled:false};
const form={action:'/login',elements:{_password:input,_csrf_token:csrf},querySelector(){return submit;},addEventListener(type,fn){callbacks[type]=fn;}};
let destination=null;
const ctx={URL,URLSearchParams,window:{addEventListener(){}},location:{origin:'http://127.0.0.1:8001',replace(path){destination=path;}},
 document:{getElementById(id){return {'login-form':form,'login-js-error':error}[id];}},
 FormData:class{constructor(f){assert.equal(f,form);assert.equal(csrf.value,'new-token');}},
 DOMParser:class{parseFromString(){return {querySelector(){return {value:'new-token'};}};}},
 DatensisReadJson:async()=>({authenticated:false}),
 fetch:async(url,opts={})=>{
  if(url==='/auth/session')return {ok:true};
  if(url==='/login'&&opts.method==='POST')return {ok:true,url:'http://127.0.0.1:8001/2fa'};
  if(url==='/login')return {ok:true,url:'http://127.0.0.1:8001/login',text:async()=>''};
  throw Error('Unexpected '+url);
 }};
vm.runInNewContext(fs.readFileSync('public/assets/login-unified.js','utf8'),ctx);
(async()=>{await callbacks.submit({preventDefault(){}});assert.equal(destination,'/2fa');assert.equal(input.value,'');assert.equal(ctx.window.__vaultBootstrapPassword,undefined);assert.equal(error.hidden,true);console.log('Authentication routes to MFA without transferring login password to the vault.');})().catch(e=>{console.error(e);process.exitCode=1;});
