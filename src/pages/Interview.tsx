import { Link } from 'react-router-dom';
import { ArrowRight, Briefcase, Bug, Calculator, Mic, Radar, Router, Siren } from 'lucide-react';
import { Mascot, SpeechBubble } from '@/components/Mascot';
import { Badge, Button, Card, PageHeader, SectionTitle } from '@/components/ui';
import { Icon } from '@/content/icons';
import { problems, trackById } from '@/content';
import { cn } from '@/lib/util';
import { useProgress } from '@/store/progress';

const BANK = [
  { topic: 'threat-modeling', icon: 'Blocks', label: 'Threat modeling & security design' },
  { topic: 'detection', icon: 'Radar', label: 'Logs & detection' },
  { topic: 'web', icon: 'Globe', label: 'Web security' },
  { topic: 'coding', icon: 'Code', label: 'Security coding challenges' },
];

export function Interview() {
  const napkin = useProgress((s) => s.napkin);
  const triage = useProgress((s) => s.triage);
  const mock = useProgress((s) => s.mock);
  const drills = useProgress((s) => s.drills);
  const lessonsDone = useProgress((s) => s.lessons);
  const career = trackById['root-access'];
  const interviewProblems = problems.filter((p) => BANK.some((b) => b.topic === p.topic)).length;

  const games = [
    {
      to: '/interview/triage',
      title: 'Alert Triage Desk',
      body: 'Work a SOC shift beside an AI triage assistant that is sometimes wrong. Escalate, close as benign, or call a false positive, and learn when to overrule the machine.',
      icon: <Radar className="h-7 w-7" />,
      color: 'from-sky-400 to-indigo-500',
      stat: triage.games ? `Best shift ${triage.best}/8 · ${triage.games} worked` : 'Not attempted yet',
    },
    {
      to: '/interview/spot-the-vuln',
      title: 'Spot the Vuln',
      body: 'Timed secure code review: tap the vulnerable line, name the bug class, learn the fix. Python, JavaScript, C, Go and cloud config.',
      icon: <Bug className="h-7 w-7" />,
      color: 'from-rose-400 to-red-500',
      stat: drills.spotVuln.games ? `Best ${drills.spotVuln.best}/16 · streak ${drills.spotVuln.bestStreak}` : 'Not attempted yet',
    },
    {
      to: '/interview/mock',
      title: 'Mock Interview',
      body: 'Five questions against the clock in the style of your target role, then a full debrief with solutions.',
      icon: <Mic className="h-7 w-7" />,
      color: 'from-fuchsia-500 to-violet-600',
      stat: mock.sessions ? `${mock.sessions} sessions · best ${mock.best}/5` : 'Not attempted yet',
    },
    {
      to: '/interview/tabletop',
      title: 'Incident Tabletop',
      body: 'Ransomware at 2 a.m., or a CFO’s hijacked inbox: you are the incident lead, and every decision has consequences.',
      icon: <Siren className="h-7 w-7" />,
      color: 'from-amber-400 to-orange-500',
      stat: drills.tabletop.runs ? `Best ${drills.tabletop.best}/100 · ${drills.tabletop.runs} run` : 'Not attempted yet',
    },
    {
      to: '/interview/ports',
      title: 'Port & Protocol Sprint',
      body: 'Ninety seconds of ports, Windows event IDs, logon types and protocol facts: the recall every SOC and network interview assumes.',
      icon: <Router className="h-7 w-7" />,
      color: 'from-emerald-400 to-teal-500',
      stat: drills.ports.games ? `Best ${drills.ports.best} correct` : 'Not attempted yet',
    },
    {
      to: '/interview/keyspace',
      title: 'Keyspace Napkin Math',
      body: 'Cracking times, entropy, log volumes, exfiltration speed and risk in dollars, estimated on the spot.',
      icon: <Calculator className="h-7 w-7" />,
      color: 'from-lime-400 to-emerald-500',
      stat: napkin.best.sprint !== undefined ? `Best sprint: ${napkin.best.sprint}` : 'Not attempted yet',
    },
  ];

  return (
    <div>
      <PageHeader
        eyebrow="Root Access"
        title="Interview prep"
        subtitle="Security interviews test fundamentals, hands-on judgement, threat modeling, code review, incident handling and how clearly you reason out loud. Train every muscle here."
        icon={<Briefcase className="h-7 w-7" />}
      />
      <div className="grid gap-5 md:grid-cols-2 xl:grid-cols-3">
        {games.map((g) => (
          <Link key={g.to} to={g.to} className="card group overflow-hidden transition-all hover:-translate-y-1 hover:border-line-strong">
            <div className={cn('flex h-32 items-center justify-between bg-gradient-to-br p-6 text-white', g.color)}>
              <div className="grid h-14 w-14 place-items-center rounded-2xl bg-white/20 backdrop-blur">{g.icon}</div>
              <ArrowRight className="h-6 w-6 opacity-70 transition-transform group-hover:translate-x-1" />
            </div>
            <div className="p-5">
              <div className="font-display text-xl font-bold text-ink">{g.title}</div>
              <p className="mt-1 text-sm text-muted">{g.body}</p>
              <div className="mt-3">
                <Badge tone="brand">{g.stat}</Badge>
              </div>
            </div>
          </Link>
        ))}
      </div>

      <div className="mt-8 grid gap-6 lg:grid-cols-[minmax(0,1fr)_380px]">
        {career && (
          <Card className="p-6">
            <SectionTitle>Career guide</SectionTitle>
            <div className="space-y-5">
              {career.modules.map((m) => (
                <div key={m.id}>
                  <div className="mb-2 flex items-center gap-2 text-sm font-bold text-ink">
                    <Icon name={m.icon} className="h-4 w-4 text-amber-500" /> {m.title}
                  </div>
                  <div className="grid gap-2 sm:grid-cols-2">
                    {m.lessons.map((l) => (
                      <Link key={l.id} to={`/lesson/${l.id}`} className={cn('flex items-center gap-2 rounded-xl border px-3 py-2 text-sm transition-colors', lessonsDone[l.id] ? 'border-emerald-400/35 text-ink' : 'border-line text-ink-soft hover:border-line-strong hover:text-ink')}>
                        <span className={cn('h-2 w-2 rounded-full', lessonsDone[l.id] ? 'bg-emerald-500' : 'bg-line-strong')} />
                        <span className="truncate">{l.title}</span>
                      </Link>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </Card>
        )}
        <div className="space-y-6">
          <Card className="p-6">
            <SectionTitle>Interview question bank</SectionTitle>
            <p className="text-sm text-muted">{interviewProblems} problems in the styles interviewers use: hands-on coding, open-ended security design, log analysis and theory questions with full solutions.</p>
            <div className="mt-4 grid gap-2">
              {BANK.map((b) => (
                <Link key={b.topic} to={`/practice?topic=${b.topic}`}>
                  <Button variant="secondary" className="w-full justify-between">
                    <span className="inline-flex items-center gap-2">
                      <Icon name={b.icon} className="h-4 w-4" /> {b.label}
                    </span>
                    <ArrowRight className="h-4 w-4" />
                  </Button>
                </Link>
              ))}
            </div>
          </Card>
          <div className="flex items-start gap-3">
            <Mascot size={64} mood="think" />
            <SpeechBubble>Interviewers care how you think. Say what you would check first, what evidence would change your mind, and who you would tell. "It depends" is fine, if you say on what.</SpeechBubble>
          </div>
        </div>
      </div>
    </div>
  );
}
