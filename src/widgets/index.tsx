import { lazy, Suspense, useEffect, useMemo, useRef, type ComponentType, type KeyboardEvent, type LazyExoticComponent } from 'react';
import { Link } from 'react-router-dom';
import { ArrowUpRight, LoaderCircle } from 'lucide-react';
import { Icon } from '@/content/icons';
import { useProgress } from '@/store/progress';
import { WidgetErrorBoundary, type WidgetProps } from './common';
import { labById } from './registry';

type Loader = () => Promise<Record<string, unknown>>;
const sandbox: Loader = () => import('./labs/sandbox');
const terminal: Loader = () => import('./labs/terminal');
const foundations: Loader = () => import('./labs/foundations');
const crypto: Loader = () => import('./labs/crypto');
const crypto2: Loader = () => import('./labs/crypto2');
const web: Loader = () => import('./labs/web');
const defense: Loader = () => import('./labs/defense');
const systems: Loader = () => import('./labs/systems');
const airisk: Loader = () => import('./labs/airisk');

function from(loader: Loader, name: string): LazyExoticComponent<ComponentType<WidgetProps>> {
  return lazy(async () => {
    const mod = await loader();
    return { default: mod[name] as ComponentType<WidgetProps> };
  });
}

export const WIDGETS: Record<string, LazyExoticComponent<ComponentType<WidgetProps>>> = {
  'python-sandbox': from(sandbox, 'PythonSandbox'),
  'c-sandbox': from(sandbox, 'CSandbox'),
  'shell': from(terminal, 'ShellLab'),
  'encoding-workbench': from(foundations, 'EncodingWorkbench'),
  'subnet-calculator': from(foundations, 'SubnetCalculator'),
  'packet-builder': from(foundations, 'PacketBuilder'),
  'tcp-handshake': from(foundations, 'TcpHandshake'),
  'dns-resolution': from(foundations, 'DnsResolver'),
  'permissions': from(foundations, 'PermissionsCalculator'),
  'cipher-cracker': from(crypto, 'CipherCracker'),
  'hash-avalanche': from(crypto, 'HashAvalanche'),
  'diffie-hellman': from(crypto, 'DiffieHellman'),
  'password-cracking': from(crypto, 'PasswordCracking'),
  'ecb-penguin': from(crypto2, 'EcbPenguin'),
  'padding-oracle': from(crypto2, 'PaddingOracleLab'),
  'rsa-toy': from(crypto2, 'RsaToy'),
  'tls-handshake': from(crypto2, 'TlsHandshake'),
  'cert-chain': from(crypto2, 'CertChain'),
  'sql-injection': from(web, 'SqlInjection'),
  'xss-sandbox': from(web, 'XssSandbox'),
  'csrf': from(web, 'CsrfLab'),
  'ssrf': from(web, 'SsrfLab'),
  'idor-api': from(web, 'IdorLab'),
  'jwt-lab': from(web, 'JwtLab'),
  'oauth-flow': from(web, 'OAuthFlow'),
  'firewall-rules': from(defense, 'FirewallRules'),
  'port-scan': from(defense, 'PortScan'),
  'ids-rules': from(defense, 'IdsRules'),
  'log-hunting': from(defense, 'LogHunting'),
  'attack-mapper': from(defense, 'AttackMapper'),
  'incident-timeline': from(defense, 'IncidentTimeline'),
  'ransomware-spread': from(defense, 'RansomwareSpread'),
  'phishing-analyzer': from(defense, 'PhishingAnalyzer'),
  'stack-smash': from(systems, 'StackSmash'),
  'heap-uaf': from(systems, 'HeapUaf'),
  'asm-stepper': from(systems, 'AsmStepper'),
  'iam-policy': from(systems, 'IamPolicy'),
  'ad-attack-path': from(systems, 'AdAttackPath'),
  'kerberos-flow': from(systems, 'KerberosFlow'),
  'prompt-injection': from(airisk, 'PromptInjection'),
  'cvss': from(airisk, 'CvssCalculator'),
  'risk-matrix': from(airisk, 'RiskMatrix'),
  'csf-mapper': from(airisk, 'CsfMapper'),
  'detection-tuning': from(airisk, 'DetectionTuning'),
  'beacon-detector': from(airisk, 'BeaconDetector'),
};

export function WidgetLoading() {
  return (
    <div className="grid h-64 place-items-center text-muted">
      <LoaderCircle className="h-6 w-6 animate-spin" />
    </div>
  );
}

/** Renders a lab by id at full size (Labs page). */
export function LabRenderer({ id, props = {} }: { id: string; props?: Record<string, unknown> }) {
  const Cmp = WIDGETS[id];
  if (!Cmp) return <div className="text-bad-ink">Unknown lab “{id}”.</div>;
  return (
    <WidgetErrorBoundary name={labById[id]?.title ?? id}>
      <Suspense fallback={<WidgetLoading />}>
        <Cmp {...props} />
      </Suspense>
    </WidgetErrorBoundary>
  );
}

/**
 * Event handlers for a lab's container: the lab counts as explored (and earns its XP) on the learner's
 * first real interaction (a tap or click, a slider or input change, a key press), not merely when it
 * appears on screen or is scrolled past.
 */
export function useLabInteraction(id: string | undefined) {
  const visitLab = useProgress((s) => s.visitLab);
  const done = useRef(false);
  useEffect(() => {
    done.current = false;
  }, [id]);
  return useMemo(() => {
    const mark = () => {
      if (done.current || !id || !labById[id]) return;
      done.current = true;
      visitLab(id);
    };
    return {
      onClickCapture: mark,
      onInputCapture: mark,
      onChangeCapture: mark,
      onKeyDownCapture: (e: KeyboardEvent) => {
        if (e.key !== 'Tab' && e.key !== 'Shift') mark();
      },
    };
  }, [id, visitLab]);
}

/** Embeds a lab inside a lesson in compact mode. */
export function WidgetHost({ id, props }: { id: string; props: Record<string, unknown> }) {
  const meta = labById[id];
  const Cmp = WIDGETS[id];
  const interaction = useLabInteraction(id);
  if (!Cmp || !meta) return <div className="my-6 rounded-2xl border border-rose-400/40 p-4 text-sm text-bad-ink">Unknown widget “{id}”.</div>;
  return (
    <section data-cy="widget" className="my-8 overflow-hidden rounded-3xl border border-line bg-surface shadow-sm">
      <header className="flex items-center gap-3 border-b border-line bg-surface-2/50 px-5 py-3">
        <div className="grid h-9 w-9 place-items-center rounded-xl bg-brand-gradient text-white">
          <Icon name={meta.icon} className="h-5 w-5" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="text-[11px] font-bold tracking-wider text-brand-ink uppercase">Interactive lab</div>
          <div className="truncate font-display font-bold text-ink">{meta.title}</div>
        </div>
        <Link to={`/labs/${id}`} className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-xs font-semibold text-muted hover:bg-surface hover:text-ink">
          Open full lab <ArrowUpRight className="h-3.5 w-3.5" />
        </Link>
      </header>
      <div className="p-5" {...interaction}>
        <WidgetErrorBoundary name={meta.title}>
          <Suspense fallback={<WidgetLoading />}>
            <Cmp {...props} compact />
          </Suspense>
        </WidgetErrorBoundary>
      </div>
    </section>
  );
}
