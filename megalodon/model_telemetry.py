"""Shared cached model observations. Refreshes never load or infer with a model."""
from datetime import datetime, timezone
from threading import Lock, Thread
from time import monotonic

from . import ai_provider, local_model_runtime, execution_boundary
from .config import AI_RUNTIMES, runtime_port


def _address(settings):
    try:
        return '127.0.0.1:%d' % runtime_port(settings.provider, settings.endpoint)
    except ValueError:
        return '127.0.0.1'


MESSAGES = {
    'unbound': local_model_runtime.MESSAGE,
    'cancelled': 'The local AI request was cancelled. You can retry when ready.',
    'generating': 'Local AI is working. Traffic collection continues in the background.',
    'model_not_local': 'This model is remote or does not support local text completion. Select another installed model.',
    'disabled': 'Local AI is disabled. Installed models appear only after an explicit refresh.',
    'ollama_unavailable': 'Ollama is unavailable on this PC. Check its service in Setup.',
    'model_missing': 'The configured model is missing. Existing models are preserved.',
    'policy_rejection': 'The configured model identity or local listener did not pass verification.',
    'request_timeout': 'Ollama did not respond within the bounded time limit. Retry verification.',
    'invalid_response': 'The last model response was incomplete or invalid. Retry verification.',
    'provider_error': 'Ollama could not run the configured model. Retry verification and review its resources.',
    'model_loading': 'Another local model check is in progress.',
    'concurrency_unavailable': 'The local request lock is unavailable. Review the local service.',
}
ERROR_STATES = {'OWNER_MODEL_BINDING_NOT_RECORDED':'unbound','REQUEST_CANCELLED':'cancelled','PROVIDER_ERROR':'provider_error','REQUEST_TIMEOUT':'request_timeout',
                'INVALID_RESPONSE':'invalid_response','OLLAMA_UNAVAILABLE':'ollama_unavailable',
                'MODEL_MISSING':'model_missing','MODEL_MISMATCH':'policy_rejection','POLICY_REJECTION':'policy_rejection','MODEL_NOT_LOCAL':'model_not_local',
                'CONCURRENCY_LIMIT_REACHED':'model_loading','CONCURRENCY_CONTROL_UNAVAILABLE':'concurrency_unavailable'}
RECENT_RESPONSE_SECONDS = 300


def _drift(settings, value):
    """Compare the pinned selection with Ollama's installed tags; no inference."""
    options = value.get('options')
    if not settings.enabled or type(options) is not list or 'state' not in value:
        return None, None
    installed = next((row for row in options if row.get('name') == settings.model), None)
    if installed is None:
        # The catalog hides remote and non-GGUF tags, so only the provider's
        # raw tag check can establish that the pinned model is really gone.
        return ('missing', None) if value.get('state') == 'model_missing' else (None, None)
    if installed.get('digest') != settings.model_digest:
        return 'digest_changed', installed.get('digest')
    return None, None


def _recent_response(value):
    if not isinstance(value, str) or not value.endswith('Z'):
        return False
    try:
        observed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        age = (datetime.now(timezone.utc) - observed).total_seconds()
    except ValueError:
        return False
    return 0 <= age <= RECENT_RESPONSE_SECONDS


class ModelTelemetry:
    def __init__(self, settings, *, inspect=None, loaded=None, catalog=None, choices=None):
        execution_boundary.require_effects_allowed()
        self.settings=settings
        self.inspect=inspect or (lambda value:ai_provider.status(value,probe=False))
        self.loaded=loaded or ai_provider.loaded_model
        self.catalog=catalog or ai_provider.model_catalog
        self.choices=choices or self._runtime_choices
        self._choices=dict(options=[],truncated=False,checked_at=None,error_code=None)
        self._lock=Lock();self._thread=None;self._key=None;self._value=None;self._at=0.;self._pending=False

    def _refresh(self,settings,key):
        execution_boundary.require_effects_allowed()
        try:
            current_enabled=self.settings().enabled
        except execution_boundary.Stage0Denied:
            raise
        except Exception:
            current_enabled=False
        execution_boundary.require_effects_allowed()
        with self._lock:
            current_key=self._key
        if not settings.enabled or not current_enabled or current_key!=key:
            result={'state':'disabled','options':[],'truncated':False}
        elif local_model_runtime.binding_failure() is not None:
            result={'state':'unbound','options':[],'truncated':False}
        else:
            try:
                execution_boundary.require_effects_allowed()
                options=self.catalog()
                execution_boundary.require_effects_allowed()
                options.sort(key=lambda row:(row['name']!=settings.model,row['name']))
                result={**self.inspect(settings),'options':options[:64],'truncated':len(options)>64}
                execution_boundary.require_effects_allowed()
                runtime={}
                if result['state']=='model_available':
                    try:runtime=self.loaded(settings)
                    except ai_provider.AIProviderError:runtime={'loaded':None,'memory_bytes':None,'vram_bytes':None}
                result={**result,**runtime,'checked_at':datetime.now(timezone.utc).isoformat().replace('+00:00','Z')}
            except execution_boundary.Stage0Denied:
                raise
            except ai_provider.AIProviderError as exc:
                result={'state':ERROR_STATES.get(exc.code,'invalid_response'),'checked_at':datetime.now(timezone.utc).isoformat().replace('+00:00','Z')}
            except (OSError, ValueError, TypeError, KeyError):
                result={'state':'ollama_unavailable','checked_at':datetime.now(timezone.utc).isoformat().replace('+00:00','Z')}
        execution_boundary.require_effects_allowed()
        with self._lock:
            if self._key==key:
                if result['state']=='model_loading' and self._value:
                    result.update(options=self._value.get('options',[]),truncated=self._value.get('truncated',False))
                self._value=result;self._at=monotonic()
            self._pending=False

    def invalidate(self):
        # A monotonic clock has no promised origin; zero may still be fresh.
        with self._lock:self._at=float('-inf')

    def _runtime_choices(self):
        settings=self.settings()
        return ai_provider.model_choices() if settings.provider=='ollama' else ai_provider.model_choices(settings)

    def refresh_installed_models(self):
        """Read installed models only for the operator's explicit Setup action."""
        execution_boundary.require_effects_allowed()
        settings=self.settings()
        execution_boundary.require_effects_allowed()
        if local_model_runtime.binding_failure() is not None:
            # Runtime observations remain separate from this explicit list read.
            execution_boundary.require_effects_allowed()
            try:
                options=self.choices()
                execution_boundary.require_effects_allowed()
                options.sort(key=lambda row:(row['name']!=settings.model,row['name']))
            except execution_boundary.Stage0Denied:
                raise
            except ai_provider.AIProviderError as exc:
                execution_boundary.require_effects_allowed()
                with self._lock:
                    self._choices=dict(options=[],truncated=False,checked_at=None,error_code=exc.code)
                raise
            except Exception:
                execution_boundary.require_effects_allowed()
                with self._lock:
                    self._choices=dict(options=[],truncated=False,checked_at=None,error_code=None)
                raise
            execution_boundary.require_effects_allowed()
            with self._lock:
                self._choices=dict(options=options[:64],truncated=len(options)>64,
                    checked_at=datetime.now(timezone.utc).isoformat().replace('+00:00','Z'),error_code=None)
            return
        execution_boundary.require_effects_allowed()
        if settings.enabled:
            self.invalidate()
            return
        options=self.catalog()
        execution_boundary.require_effects_allowed()
        options.sort(key=lambda row:(row['name']!=settings.model,row['name']))
        key=(settings.enabled,settings.model,settings.model_digest,settings.compute_mode)
        result={'state':'disabled','options':options[:64],'truncated':len(options)>64,
                'checked_at':datetime.now(timezone.utc).isoformat().replace('+00:00','Z')}
        execution_boundary.require_effects_allowed()
        with self._lock:
            self._key=key;self._value=result;self._at=monotonic()

    def snapshot(self):
        execution_boundary.require_effects_allowed()
        settings=self.settings();key=(settings.enabled,settings.model,settings.model_digest,settings.compute_mode)
        execution_boundary.require_effects_allowed()
        failure=local_model_runtime.binding_failure()
        execution_boundary.require_effects_allowed()
        if failure is not None:
            # No thread, provider read or historical observation can imply readiness.
            with self._lock:
                choices=dict(self._choices)
            connection=('reachable' if choices['checked_at'] else 'unavailable' if choices['error_code']=='OLLAMA_UNAVAILABLE'
                        else 'error' if choices['error_code'] else 'unchecked')
            message=local_model_runtime.MESSAGE
            if choices['error_code']:
                message=MESSAGES.get(ERROR_STATES.get(choices['error_code']),'Installed models could not be read.')+' '+message
            return dict(timeout_seconds=settings.timeout_seconds,running=False,started_at=None,
                options=choices['options'],truncated=choices['truncated'],compute_mode=settings.compute_mode,
                selected_digest=settings.model_digest,state='needs_setup',model=settings.model,
                model_state='unbound' if settings.enabled else 'disabled',binding_status='UNBOUND',selection_available=True,
                connection_state=connection,runtime=AI_RUNTIMES.get(settings.provider,'Ollama'),
                runtime_address=_address(settings),
                model_present=False,message=message,
                updated_at=choices['checked_at'],last_response_at=None,last_attempt_at=None,error_code=failure,
                last_error_code=None,drift=None,installed_digest=None,response_ms=None,
                inference_verified=False,loaded=None,memory_bytes=None,vram_bytes=None)
        with self._lock:
            if key!=self._key:self._key=key;self._value=None;self._at=0
            refresh_after=2 if (self._value or {}).get('state')=='model_loading' else 30
            if not settings.enabled:
                if self._value is None:
                    self._value={'state':'disabled','options':[],'truncated':False};self._at=monotonic()
            elif not self._pending and (self._value is None or monotonic()-self._at>=refresh_after):
                self._pending=True;self._thread=Thread(target=self._refresh,args=(settings,key),daemon=True,name='megalodon-model-status')
                execution_boundary.require_effects_allowed()
                self._thread.start()
            value=dict(self._value or {});stale=bool(settings.enabled and self._value and monotonic()-self._at>90)
        execution_boundary.require_effects_allowed()
        observation=ai_provider.last_observation(settings)
        execution_boundary.require_effects_allowed()
        state=value.get('state','checking');accepted=observation.get('last_response_at')
        error=observation.get('error_code')
        # A new successful metadata admission can establish reconnection after
        # a failed request. Keep that request's history, without freezing the
        # current provider state or claiming a new accepted inference response.
        recovered = False
        if state=='model_available' and error in {'OLLAMA_UNAVAILABLE','REQUEST_TIMEOUT','PROVIDER_ERROR','MODEL_MISSING'}:
            try:
                recovered = (datetime.fromisoformat(value['checked_at'].replace('Z','+00:00')) >
                             datetime.fromisoformat(observation['last_attempt_at'].replace('Z','+00:00')))
            except (KeyError, TypeError, ValueError):
                pass
        if state=='model_available' and error and not recovered:state=ERROR_STATES.get(error,'invalid_response')
        if stale:state='stale'
        if observation.get('running'):state='generating'
        verified=state=='model_available' and _recent_response(accepted) and not error
        drift,installed_digest=_drift(settings,value)
        if drift=='digest_changed':
            message=('Ollama now has a different copy of '+settings.model+' than the one MEGALODON pinned (pinned '
                     +settings.model_digest[:12]+', installed '+installed_digest[:12]+'). Use the installed version to keep using it.')
        elif drift=='missing':
            message=(settings.model+' is no longer installed in Ollama. Choose one of the installed models.'
                     if value.get('options') else settings.model+' is no longer installed in Ollama, and Ollama lists no other local models.')
        else:
            message=None
        message=message or MESSAGES.get(state,'Checking the configured local model.' if state=='checking' else
            'Model observation is stale; checking again.' if state=='stale' else
            'Configured model is present; verify its response in Setup.' if not accepted else
            'Configured model is present. Last accepted response '+accepted+
            ('.' if verified else ' does not confirm current readiness; verify again.'))
        workflow='connected' if verified else 'ready' if state=='model_available' else 'collecting' if state in ('checking','model_loading','generating') else 'needs_setup' if state=='disabled' else 'error'
        return dict(timeout_seconds=settings.timeout_seconds,running=bool(observation.get('running')),started_at=observation.get('started_at'),options=value.get('options',[]),truncated=value.get('truncated',False),compute_mode=settings.compute_mode,selected_digest=settings.model_digest,state=workflow,model=settings.model,model_state=state,model_present=value.get('state')=='model_available',
            message=(settings.model+' · '+('CPU' if settings.compute_mode=='cpu' else 'Ollama automatic compute')+' advice. '+message)[:512],updated_at=value.get('checked_at'),
            last_response_at=accepted,last_attempt_at=observation.get('last_attempt_at'),error_code=None if recovered else error,
            last_error_code=error,
            drift=drift,installed_digest=installed_digest,
            response_ms=observation.get('duration_ms'),inference_verified=verified,**{k:value.get(k) for k in ('loaded','memory_bytes','vram_bytes')})
