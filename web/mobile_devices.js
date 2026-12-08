/* Existing AIOA operator panel transport. Core remains the authority. */
(function (root) {
  'use strict';
  const copy = value => JSON.parse(JSON.stringify(value));
  // Registry counts are not an Android liveness or signed-status assertion.
  function presentation(state) {
    const ready=state?.phase==='READY' && state.observed===true;
    return {operatorReady:ready,
      trustedDevices:ready?state.devices.filter(x=>x.revoked===false).length:null,
      pendingApprovals:ready?state.pending.filter(x=>x.state==='PENDING').length:null,
      activeSessions:ready?state.devices.reduce((sum,x)=>sum+(x.active_sessions || 0),0):null};
  }
  const canRevokeDevice = row => row.revoked===false || row.active_sessions>0 || row.pending_enrollments>0;
  function createDeviceConsole(credential, fetcher = root.fetch.bind(root), clock = () => Math.floor(Date.now()/1000)) {
    if (!/^[A-Za-z0-9_-]{43}$/.test(credential)) throw Error('LOCAL_OPERATOR_REQUIRED');
    let token = credential, busy = false, generation = 0,registryRevision=0,polling=false;
    let uncertainMutation=false,authorizationFailed=false,githubApprovalAttempted=false;
    let state = {phase:'READY', observed:false, pending:[], devices:[], invite:null, message:'',coreStatus:null,coreStatusAt:null,toolResult:null,toolRequest:null,toolState:'NOT_RUN',toolError:null,toolProposal:null};
    async function validateCptPreview(data,request) {
      const exact=(value,keys)=>value && typeof value==='object' && !Array.isArray(value) &&
        Object.keys(value).sort().join(',')===keys.split(',').sort().join(',');
      const hash=value=>typeof value==='string' && /^[a-f0-9]{64}$/.test(value);
      const sha=async text=>Array.from(new Uint8Array(await root.crypto.subtle.digest('SHA-256',new TextEncoder().encode(text))),
        x=>x.toString(16).padStart(2,'0')).join('');
      const metadata=data.data,receipt=data.receipt;
      if(!exact(data,'data,receipt,signature,preview') ||
          !exact(receipt,'schema,request_id,operation,request_digest,data_sha256,source_sha,capsule_digest,core_instance_id,observed_at,effect,execution_authorized,provider_calls,external_calls,automatic_retry') ||
          !hash(receipt.request_digest) || !hash(receipt.data_sha256) || !hash(receipt.capsule_digest) ||
          !/^[a-f0-9]{40}$/.test(receipt.source_sha) || !hash(receipt.core_instance_id) ||
          !Number.isSafeInteger(receipt.observed_at) || receipt.observed_at<0 ||
          typeof data.signature!=='string' || !/^[A-Za-z0-9+/]{8,128}={0,2}$/.test(data.signature) ||
          metadata?.execution_authorized!==false || metadata.human_review_required!==true ||
          metadata.input_sha256!==await sha(request.payload.prompt))throw Error('INVALID_READBACK');
      const fields='status,input_sha256,execution_authorized,human_review_required';
      if(metadata.status==='CPT_DRAFT_PREVIEW_ONLY') {
        if(!exact(metadata,fields+',template_version,transformation_version,review_input_sha256,transformed_prompt_sha256,transformed_prompt_bytes') ||
            !exact(data.preview,'transformed_prompt') || typeof data.preview.transformed_prompt!=='string' ||
            typeof metadata.template_version!=='string' || metadata.template_version.length>128 ||
            typeof metadata.transformation_version!=='string' || metadata.transformation_version.length>128 ||
            !hash(metadata.review_input_sha256) || !hash(metadata.transformed_prompt_sha256))throw Error('INVALID_READBACK');
        const text=data.preview.transformed_prompt,bytes=new TextEncoder().encode(text).length;
        if(!bytes || bytes>16000 || bytes!==metadata.transformed_prompt_bytes ||
            await sha(text)!==metadata.transformed_prompt_sha256)throw Error('INVALID_READBACK');
      } else if(metadata.status!=='INPUT_REJECTED' || !exact(metadata,fields+',error') ||
          metadata.error!=='CPT_INPUT_INVALID' || data.preview!==null)throw Error('INVALID_READBACK');
      const canonical=JSON.stringify(Object.fromEntries(Object.keys(metadata).sort().map(k=>[k,metadata[k]])));
      if(await sha(canonical)!==receipt.data_sha256)throw Error('INVALID_READBACK');
      // This authenticated Native channel supplies the receipt. These checks bind
      // its displayed text; they do not claim independent browser signature trust.
    }
    function clearPrivateState(phase) {
      generation++;token='';
      state={phase,observed:false,pending:[],devices:[],invite:null,coreStatus:null,coreStatusAt:null,
        toolResult:null,toolRequest:null,toolState:'NOT_RUN',toolError:null,toolProposal:null,message:'LOCAL_OPERATOR_REQUIRED'};
    }
    async function call(value, mutation, apply,backgroundRead=false) {
      const chat=value.op.startsWith('chat_');
      const background=chat || backgroundRead;
      const refuse=message=>{const error=Error(message);error.notDispatched=true;throw error;};
      if (!token || authorizationFailed) refuse('LOCAL_OPERATOR_REQUIRED');
      if (!background && busy) refuse('BUSY');
      // A failed registry READ is stale presentation, not an uncertain effect.
      // Chat still passes its own authenticated Core session/warrant checks.
      if (mutation && state.phase !== 'READY' && (!chat || uncertainMutation)) refuse('READBACK_REQUIRED');
      if(!background)busy = true;
      if(value.op.startsWith('pairing_') && mutation)registryRevision++;
      const registryTicket=registryRevision;
      const epoch = generation;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), value.op==='tool_proposal'?45000:value.op==='tool_read'?30000:8000);
      try {
        const response = await fetcher('/api/native-operator', {
          method:'POST', credentials:'same-origin', redirect:'error', cache:'no-store', signal:controller.signal,
          headers:{'Content-Type':'application/json', 'X-AIOA-Session-Token':token},
          body:JSON.stringify(value)
        });
        if (!response.ok) throw Error(response.status === 403 ? 'LOCAL_OPERATOR_REQUIRED' : 'UNKNOWN_READBACK_REQUIRED');
        const envelope = await response.json();
        if (epoch !== generation || !token) throw Error('LOCAL_OPERATOR_REQUIRED');
        if (!envelope || envelope.ok !== true || !envelope.data || typeof envelope.data !== 'object') throw Error('UNKNOWN_READBACK_REQUIRED');
        if(value.op==='critic_transform_preview')await validateCptPreview(envelope.data,value);
        if(epoch!==generation || !token)throw Error('LOCAL_OPERATOR_REQUIRED');
        if(backgroundRead && registryTicket!==registryRevision)return copy(envelope.data);
        apply(copy(envelope.data));
        // Only pairing registry readback can resolve an uncertain pairing
        // mutation. Chat traffic cannot resolve a pairing mutation.
        if(value.op==='pairing_list' && (!backgroundRead || !uncertainMutation)) {
          uncertainMutation=false;state.phase='READY';state.message='';
        } else if(!background && state.phase!=='UNKNOWN') {
          state.phase = 'READY'; state.message = '';
        }
        return copy(envelope.data);
      } catch (error) {
        if (epoch !== generation || !token) throw Error('LOCAL_OPERATOR_REQUIRED');
        const message=error.message === 'LOCAL_OPERATOR_REQUIRED' ? error.message : 'UNKNOWN_READBACK_REQUIRED';
        if(backgroundRead && registryTicket!==registryRevision && message!=='LOCAL_OPERATOR_REQUIRED')return;
        if(!chat || message==='LOCAL_OPERATOR_REQUIRED') {
          if(mutation && !chat)uncertainMutation=true;
          if(message==='LOCAL_OPERATOR_REQUIRED') {
            authorizationFailed=true;clearPrivateState('UNKNOWN');
          } else {
            state.phase = 'UNKNOWN';state.observed = false;state.message=message;
          }
        }
        throw Error(message);
      } finally { clearTimeout(timer); if(!background)busy = false; }
    }
    function receiveGithub(data) {
      if(data.operation_id!==state.githubOperation || typeof data.status!=='string')throw Error('INVALID_READBACK');
      state.githubWrite=data;
      if(data.review)state.toolProposal=data;
    }
    return Object.freeze({
      preview:(operation,payload,requestId)=>{
        if(!['command_advice','mail_preview','critic_transform_preview'].includes(operation))return Promise.reject(Error('REVIEW_REQUIRED'));
        if(state.phase!=='READY' || !state.observed)return Promise.reject(Error('READBACK_REQUIRED'));
        const bytes=value=>typeof value==='string'?new TextEncoder().encode(value).length:Infinity;
        if(!payload || typeof payload!=='object' || bytes(JSON.stringify(payload))>12000 ||
            operation==='command_advice' && (typeof payload.command!=='string' || !payload.command.trim() || bytes(payload.command)>2000) ||
            operation==='mail_preview' && bytes(payload.body_text)>8192 ||
            operation==='critic_transform_preview' && (typeof payload.prompt!=='string' || !payload.prompt.trim() || bytes(payload.prompt)>8000))
          return Promise.reject(Error('PREVIEW_INPUT_LIMIT'));
        requestId=requestId || Array.from(root.crypto.getRandomValues(new Uint8Array(16)),x=>x.toString(16).padStart(2,'0')).join('');
        if(!/^[a-f0-9]{32}$/.test(requestId))return Promise.reject(Error('REVIEW_REQUIRED'));
        return call({op:operation,request_id:requestId,payload},false,data=>{
          const receipt=data.receipt;
          if(receipt?.schema!=='aioa.native-advisory-receipt.v1' || receipt.request_id!==requestId ||
              receipt.operation!==operation || receipt.effect!=='ADVISORY_PREVIEW' || receipt.execution_authorized!==false ||
              receipt.provider_calls!==0 || receipt.external_calls!==0 || receipt.automatic_retry!==false)throw Error('INVALID_READBACK');
          if(operation==='critic_transform_preview' && data.data?.status==='CPT_DRAFT_PREVIEW_ONLY' &&
              (typeof data.preview?.transformed_prompt!=='string' || bytes(data.preview.transformed_prompt)>16000))throw Error('INVALID_READBACK');
          state.advisoryPreview=data;
        });
      },
      readTool:async(operation,requestId,selectionDigest)=>{
        if(busy)throw Error('BUSY');
        if(!['github.repository','github.code_context','github.demo_context','github.issues','git.status','git.log','git.branches'].includes(operation))throw Error('TOOL_OPERATION_DENIED');
        if(state.phase!=='READY' || !state.observed)throw Error('READBACK_REQUIRED');
        requestId=requestId || Array.from(root.crypto.getRandomValues(new Uint8Array(16)),x=>x.toString(16).padStart(2,'0')).join('');
        if(!/^[a-f0-9]{32}$/.test(requestId))throw Error('TOOL_OPERATION_DENIED');
        const selected=operation==='github.code_context' && state.coreStatus?.components?.github_read?.enrolled_selection;
        if(selected || selectionDigest){
          if(!selected || !/^[a-f0-9]{64}$/.test(selectionDigest || '') ||
              selectionDigest!==selected.source_sha256)throw Error('GITHUB_SELECTION_READ_CHANGED');
        }
        state.toolRequest=requestId;state.toolResult=null;state.toolState='PENDING';state.toolError=null;
        return call({op:'tool_read',request_id:requestId,operation,...(selected?{selection_sha256:selectionDigest}:{})},false,data=>{
          if(data.receipt?.schema!=='aioa.native-tool-read-receipt.v1' || data.receipt.effect!=='READ' ||
             data.receipt.request_id!==requestId || data.receipt.operation!==operation)throw Error('INVALID_READBACK');
          if(selected && (data.receipt.selection_sha256!==selectionDigest || data.data?.selection_sha256!==selectionDigest))
            throw Error('GITHUB_SELECTION_READ_CHANGED');
          state.toolResult=data;state.toolState='VERIFIED';
        }).catch(error=>{state.toolState='UNKNOWN';throw error;});
      },
      readToolResult:()=>{
        if(!state.toolRequest)return Promise.reject(Error('READBACK_REQUIRED'));
        return call({op:'tool_readback',request_id:state.toolRequest},false,data=>{
          if(data.receipt?.schema==='aioa.native-tool-read-receipt.v1' && data.receipt.effect==='READ' && data.receipt.request_id===state.toolRequest) {
            state.toolResult=data;state.toolState='VERIFIED';state.toolError=null;
          } else if(['UNKNOWN','NOT_FOUND'].includes(data.state) && data.request_id===state.toolRequest) {
            state.toolState=data.state;state.toolResult=null;
            state.toolError=data.error_code==='TOOL_READ_TIMEOUT'?'TOOL_READ_TIMEOUT':null;
          } else throw Error('INVALID_READBACK');
        });
      },
      proposeTool:chatRequestId=>{
        if(!/^[a-f0-9]{32}$/.test(chatRequestId))return Promise.reject(Error('TOOL_OPERATION_DENIED'));
        const requestId=Array.from(root.crypto.getRandomValues(new Uint8Array(16)),x=>x.toString(16).padStart(2,'0')).join('');
        const previous=state.githubOperation;
        state.githubOperation=requestId;state.githubWrite=null;state.toolProposal=null;
        return call({op:'tool_proposal',request_id:requestId,chat_request_id:chatRequestId},false,data=>{
          if(data.execution_authorized!==false || !['issue.create','code.commit_draft_pr'].includes(data.proposal?.operation))throw Error('INVALID_READBACK');
          if(data.proposal.operation==='code.commit_draft_pr') {
            if(!/^[a-f0-9]{32}$/.test(data.operation_id) || data.proposal.source_chat_request_id!==chatRequestId)throw Error('INVALID_READBACK');
            state.githubOperation=data.operation_id;
            if(previous!==data.operation_id)githubApprovalAttempted=false;
            receiveGithub(data);
          }
          state.toolProposal=data;
        });
      },
      githubStatus:operationId=>{
        if(operationId!==undefined) {
          if(!/^[a-f0-9]{32}$/.test(operationId))return Promise.reject(Error('REVIEW_REQUIRED'));
          if(operationId!==state.githubOperation){githubApprovalAttempted=false;state.githubWrite=null;}
          state.githubOperation=operationId;
        }
        if(!state.githubOperation)return Promise.reject(Error('REVIEW_REQUIRED'));
        return call({op:'github_write_status',operation_id:state.githubOperation},false,receiveGithub);
      },
      githubHistory:()=>call({op:'github_write_list'},false,data=>{
        if(!Array.isArray(data.operations) || data.operations.length>20 ||
            !data.operations.every(x=>/^[a-f0-9]{32}$/.test(x.operation_id)))throw Error('INVALID_READBACK');
        state.githubHistory=data;
      }),
      githubApprove:()=>{
        const review=state.githubWrite;
        if(githubApprovalAttempted || review?.approval_available!==true || !/^[a-f0-9]{64}$/.test(review.review_digest))return Promise.reject(Error('REVIEW_REQUIRED'));
        githubApprovalAttempted=true;
        return call({op:'github_write_approve',operation_id:state.githubOperation,review_digest:review.review_digest},true,receiveGithub);
      },
      githubReconcile:()=>{
        if(state.githubWrite?.readback_available!==true)return Promise.reject(Error('READBACK_REQUIRED'));
        return call({op:'github_write_reconcile',operation_id:state.githubOperation},false,receiveGithub);
      },
      githubStop:()=>{
        if(!state.githubOperation)return Promise.reject(Error('READBACK_REQUIRED'));
        return call({op:'github_write_stop',operation_id:state.githubOperation},false,receiveGithub);
      },
      chatCall:value=>{
        if(!value || !['chat_catalog','chat_threads','chat_thread','chat_request','chat_review','chat_propose','chat_stop',
          'chat_send','chat_session_status','chat_session_stop'].includes(value.op))return Promise.reject(Error('LOCAL_OPERATOR_REQUIRED'));
        return call(value,['chat_propose','chat_send','chat_stop','chat_session_stop'].includes(value.op),()=>{});
      },
      snapshot:() => copy({...state, busy,polling,githubApprovalAttempted}),
      refresh:async({background=false}={}) => {
        if(background && (polling || busy || uncertainMutation || authorizationFailed || !token))return;
        if(background)polling=true;
        try{return await call({op:'pairing_list'}, false, data => {
        if (!Array.isArray(data.pending) || !Array.isArray(data.devices) || data.pending.length>128 || data.devices.length>128) throw Error('INVALID_READBACK');
        state.pending=data.pending; state.devices=data.devices; state.observed=true;
        },background);}finally{if(background)polling=false;}
      },
      status:async () => {
        // An unrelated read must never resolve an uncertain pairing mutation.
        if(state.phase!=='READY' || !state.observed) throw Error('READBACK_REQUIRED');
        return call({op:'status'},false,data=>{
          if(!['NATIVE_STATUS_READ_ONLY_V1','NATIVE_ADVISORY_CHAT_V1'].includes(data.profile) ||
              !Number.isSafeInteger(data.model_calls) || data.model_calls<0 ||
              data.profile==='NATIVE_STATUS_READ_ONLY_V1' && data.model_calls!==0 ||
              !Array.isArray(data.sessions) || data.sessions.length>8 ||
              !Array.isArray(data.observations) || data.observations.length>8 ||
              typeof data.history_truncated!=='boolean') throw Error('INVALID_READBACK');
          for(const row of data.observations) {
            const p=row?.proof;
            if(!p || !Number.isSafeInteger(p.issued_at) || !Number.isSafeInteger(p.expires_at) ||
                p.issued_at<0 || p.expires_at<p.issued_at || p.expires_at>253402300799 ||
                typeof row.signature!=='string') throw Error('INVALID_READBACK');
          }
          state.coreStatus=data;state.coreStatusAt=clock();
        });
      },
      invite:() => call({op:'pairing_invite'}, true, data => { state.invite=data; }),
      approve:async (requestId, reviewedDigest) => {
        if (busy) throw Error('BUSY');
        const selected=state.pending.find(x=>x.request_id===requestId);
        if (!selected || selected.request_digest!==reviewedDigest || selected.state!=='PENDING' || selected.expires_at<=clock()) throw Error('REVIEW_REQUIRED');
        return call({op:'pairing_approve', request_id:requestId, request_digest:reviewedDigest, sas:selected.sas}, true, data => {
          if (data.request_id!==requestId || data.request_digest!==reviewedDigest || data.state!=='APPROVED') throw Error('INVALID_APPROVAL_READBACK');
          state.pending=state.pending.map(x=>x.request_id===requestId ? data : x);
        });
      },
      revoke:async deviceId => {
        const selected=state.devices.find(x=>x.device_id===deviceId && canRevokeDevice(x));
        if (!selected) throw Error('REVIEW_REQUIRED');
        return call({op:'pairing_revoke', device_id:deviceId}, true, data => {
          if (data.device_id!==deviceId || data.revoked!==true) throw Error('INVALID_REVOCATION_READBACK');
          state.devices=state.devices.map(x=>x.device_id===deviceId ? {...x,revoked:true,active_sessions:0,pending_enrollments:0} : x);
        });
      },
      close:() => clearPrivateState('LOCKED')
    });
  }
  const api={createDeviceConsole,canRevokeDevice,presentation};
  if (typeof module !== 'undefined' && module.exports) module.exports=api;
  else root.AIOAMobileDevices=Object.freeze(api);
})(typeof globalThis !== 'undefined' ? globalThis : this);
