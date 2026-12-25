import { motion } from 'framer-motion';
import {
  ArrowRight,
  BrainCircuit,
  Eye,
  Globe,
  History,
  Lock,
  MessageSquareWarning,
  ScanLine,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { Logo } from '../components/Logo';

interface LandingPageProps {
  onScanNow: () => void;
  onExploreDashboard: () => void;
}

const FEATURES = [
  {
    icon: MessageSquareWarning,
    title: 'Explainable Message Analysis',
    desc: 'Paste SMS, emails, or WhatsApp messages. PhishNet highlights exact urgency cues, OTP traps, and impersonation phrases.',
  },
  {
    icon: Globe,
    title: 'Deep URL Inspection',
    desc: 'Detect lookalike domains, homograph tricks, raw IP URLs, suspicious TLDs, and redirect chains without ever opening the link.',
  },
  {
    icon: ScanLine,
    title: 'Multimodal Screenshot OCR',
    desc: 'Upload PNG or JPEG captures of chats, invoices, or fake login screens. Extract text, phone numbers, URLs, and visual red flags.',
  },
  {
    icon: ShieldAlert,
    title: 'Brand Impersonation Defense',
    desc: 'Identify spoofed banks, couriers, and government authorities by cross-checking sender context and domain patterns.',
  },
  {
    icon: BrainCircuit,
    title: 'Hybrid AI + Heuristics',
    desc: 'Pairs Gemini AI contextual reasoning with deterministic security rules so prompt-injection attacks cannot fake a SAFE result.',
  },
  {
    icon: History,
    title: 'Threat Intelligence History',
    desc: 'Track observed scans, filter threats by severity, audit detailed reports, and visualize emerging fraud patterns over time.',
  },
];

const STEPS = [
  {
    num: '01',
    title: 'Submit Untrusted Content',
    desc: 'Paste a message, enter a URL, or upload a screenshot of a suspicious conversation.',
  },
  {
    num: '02',
    title: 'Deterministic & AI Inspection',
    desc: 'Inputs are sanitized, parsed for heuristics, checked against domain rules, OCR, and Gemini AI reasoning.',
  },
  {
    num: '03',
    title: 'Explainable Security Verdict',
    desc: 'Receive a calibrated 0–100 risk score, highlighted evidence, breakdown bars, and concrete safety actions.',
  },
];

export function LandingPage({ onScanNow, onExploreDashboard }: LandingPageProps) {
  return (
    <div className="min-h-screen bg-navy-950 text-slate-100 cyber-grid relative overflow-hidden">
      {/* Ambient radial lighting */}
      <div className="pointer-events-none absolute -top-40 left-1/2 h-[540px] w-[900px] -translate-x-1/2 rounded-full bg-blue-600/15 blur-[130px]" />
      <div className="pointer-events-none absolute right-0 top-[30%] h-[420px] w-[420px] rounded-full bg-cyan-500/10 blur-[120px]" />

      {/* Header */}
      <header className="relative z-10 border-b border-slate-800/70 bg-navy-950/60 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-6 py-4">
          <Logo />
          <nav className="hidden items-center gap-8 text-sm text-slate-300 md:flex">
            <a href="#features" className="hover:text-cyan-300 transition-colors">
              Capabilities
            </a>
            <a href="#how-it-works" className="hover:text-cyan-300 transition-colors">
              How It Works
            </a>
            <a href="#security" className="hover:text-cyan-300 transition-colors">
              Architecture
            </a>
          </nav>
          <div className="flex items-center gap-3">
            <button
              onClick={onExploreDashboard}
              className="hidden rounded-lg px-4 py-2 text-sm font-medium text-slate-200 hover:bg-navy-800/80 transition sm:inline-flex"
            >
              Dashboard
            </button>
            <button
              onClick={onScanNow}
              className="inline-flex items-center gap-1.5 rounded-lg bg-gradient-to-r from-blue-600 to-cyan-500 px-4 py-2 text-sm font-semibold text-white shadow-lg shadow-cyan-500/20 hover:brightness-110 transition"
            >
              Scan Now
              <ArrowRight className="h-4 w-4" />
            </button>
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <section className="relative z-10 mx-auto max-w-7xl px-6 pb-20 pt-16 md:pt-24">
        <div className="grid grid-cols-1 items-center gap-14 lg:grid-cols-12">
          <motion.div
            initial={{ opacity: 0, y: 16 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.5 }}
            className="lg:col-span-7 space-y-6"
          >
            <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3.5 py-1.5 text-xs font-medium text-cyan-300">
              <Sparkles className="h-3.5 w-3.5" />
              AI-Powered Digital Fraud & Phishing Defense
            </div>

            <h1 className="text-4xl font-extrabold leading-[1.08] tracking-tight text-white sm:text-6xl">
              Don&apos;t Trust.{' '}
              <span className="bg-gradient-to-r from-cyan-300 via-blue-400 to-cyan-400 bg-clip-text text-transparent">
                Verify.
              </span>
            </h1>

            <p className="max-w-xl text-base leading-relaxed text-slate-300 sm:text-lg">
              PhishNet analyzes suspicious SMS messages, emails, WhatsApp chats, URLs, and
              screenshots before you interact—combining Gemini AI reasoning, OCR, and
              deterministic security heuristics into clear, explainable threat reports.
            </p>

            <div className="flex flex-wrap items-center gap-4 pt-2">
              <button
                onClick={onScanNow}
                className="glow-cyan inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 px-6 py-3.5 text-sm font-semibold text-white transition hover:scale-[1.02] hover:brightness-110"
              >
                <ShieldCheck className="h-4 w-4" />
                Scan Now
              </button>
              <button
                onClick={onExploreDashboard}
                className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-navy-900/75 px-6 py-3.5 text-sm font-semibold text-slate-200 transition hover:border-cyan-500/50 hover:text-white"
              >
                Explore Dashboard
                <ArrowRight className="h-4 w-4" />
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-6 pt-4 text-xs text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <Lock className="h-3.5 w-3.5 text-emerald-400" />
                Zero Auto-Visited Links
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Eye className="h-3.5 w-3.5 text-cyan-400" />
                Explainable Evidence
              </span>
              <span className="inline-flex items-center gap-1.5">
                <ShieldAlert className="h-3.5 w-3.5 text-blue-400" />
                Prompt-Injection Resistant
              </span>
            </div>
          </motion.div>

          {/* Animated Security Radar Visualization */}
          <motion.div
            initial={{ opacity: 0, scale: 0.94 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={{ duration: 0.6, delay: 0.1 }}
            className="lg:col-span-5 flex justify-center"
          >
            <div className="relative flex h-[340px] w-[340px] items-center justify-center sm:h-[380px] sm:w-[380px]">
              {/* Concentric rings */}
              <div className="absolute inset-0 rounded-full border border-blue-500/15" />
              <div className="absolute inset-8 rounded-full border border-cyan-500/20" />
              <div className="absolute inset-16 rounded-full border border-blue-400/25 border-dashed" />
              <motion.div
                animate={{ rotate: 360 }}
                transition={{ repeat: Infinity, duration: 14, ease: 'linear' }}
                className="absolute inset-4 rounded-full"
                style={{
                  background:
                    'conic-gradient(from 0deg, rgba(6,182,212,0.22) 0deg, transparent 70deg, transparent 360deg)',
                }}
              />

              {/* Central Shield */}
              <div className="relative z-10 flex h-28 w-28 flex-col items-center justify-center rounded-3xl border border-cyan-400/40 bg-navy-900/90 shadow-[0_0_50px_-10px_rgba(6,182,212,0.6)]">
                <ShieldCheck className="h-12 w-12 text-cyan-300" strokeWidth={1.8} />
                <span className="mt-1 font-mono text-[10px] font-semibold text-cyan-200 tracking-widest">
                  ACTIVE
                </span>
              </div>

              {/* Floating Threat Cards */}
              <motion.div
                animate={{ y: [-5, 5, -5] }}
                transition={{ repeat: Infinity, duration: 4.5, ease: 'easeInOut' }}
                className="glass-panel absolute -left-2 top-8 rounded-xl px-3.5 py-2.5 shadow-xl"
              >
                <div className="flex items-center gap-2 text-xs">
                  <span className="h-2 w-2 rounded-full bg-rose-500 animate-pulse" />
                  <span className="font-mono text-rose-300">paypa1-check.online</span>
                </div>
                <div className="mt-0.5 text-[10px] text-slate-400">Lookalike domain blocked</div>
              </motion.div>

              <motion.div
                animate={{ y: [5, -5, 5] }}
                transition={{ repeat: Infinity, duration: 5.2, ease: 'easeInOut' }}
                className="glass-panel absolute -right-2 bottom-12 rounded-xl px-3.5 py-2.5 shadow-xl"
              >
                <div className="flex items-center gap-2 text-xs">
                  <span className="h-2 w-2 rounded-full bg-amber-400" />
                  <span className="font-semibold text-amber-200">KYC Urgency Trap</span>
                </div>
                <div className="mt-0.5 font-mono text-[10px] text-slate-400">Risk Score: 92 / 100</div>
              </motion.div>

              <motion.div
                animate={{ y: [-4, 4, -4] }}
                transition={{ repeat: Infinity, duration: 4.8, ease: 'easeInOut' }}
                className="glass-panel absolute bottom-1 left-8 rounded-xl px-3 py-2 shadow-xl"
              >
                <div className="flex items-center gap-2 text-[11px]">
                  <span className="h-2 w-2 rounded-full bg-emerald-400" />
                  <span className="font-medium text-emerald-300">Bank Alert · Verified Safe</span>
                </div>
              </motion.div>
            </div>
          </motion.div>
        </div>
      </section>

      {/* Capabilities Stats Strip */}
      <section className="relative z-10 border-y border-slate-800/70 bg-navy-900/45 backdrop-blur-sm">
        <div className="mx-auto grid max-w-7xl grid-cols-2 gap-6 px-6 py-10 md:grid-cols-4">
          {[
            { value: '3', label: 'Detection Modalities', sub: 'Text · URL · Screenshot' },
            { value: '6', label: 'Risk Dimensions', sub: 'Explainable Breakdown' },
            { value: '0–100', label: 'Calibrated Score', sub: 'Safe · Suspicious · High Risk' },
            { value: '5+', label: 'Live Demo Scenarios', sub: 'Real Backend Pipeline' },
          ].map((stat) => (
            <div key={stat.label} className="text-center md:text-left">
              <div className="font-mono text-3xl font-extrabold text-cyan-300">{stat.value}</div>
              <div className="mt-1 text-sm font-semibold text-white">{stat.label}</div>
              <div className="text-xs text-slate-400">{stat.sub}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Feature Grid */}
      <section id="features" className="relative z-10 mx-auto max-w-7xl px-6 py-20">
        <div className="mb-12 max-w-2xl">
          <h2 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">
            Built like a modern security operations platform
          </h2>
          <p className="mt-3 text-slate-400">
            Beyond black-box labels, PhishNet surfaces concrete linguistic, structural, and visual
            evidence so users understand exactly why content is trustworthy or risky.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-5 md:grid-cols-2 lg:grid-cols-3">
          {FEATURES.map((feat, i) => {
            const Icon = feat.icon;
            return (
              <motion.div
                key={feat.title}
                initial={{ opacity: 0, y: 14 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true }}
                transition={{ duration: 0.35, delay: i * 0.05 }}
                className="glass-card group rounded-2xl p-6 transition hover:border-cyan-500/35 hover:bg-navy-800/70"
              >
                <div className="mb-4 flex h-11 w-11 items-center justify-center rounded-xl border border-cyan-500/25 bg-cyan-500/10 text-cyan-300 transition group-hover:scale-105">
                  <Icon className="h-5 w-5" />
                </div>
                <h3 className="text-base font-semibold text-white">{feat.title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">{feat.desc}</p>
              </motion.div>
            );
          })}
        </div>
      </section>

      {/* How It Works */}
      <section id="how-it-works" className="relative z-10 mx-auto max-w-7xl px-6 pb-20">
        <div className="glass-panel rounded-3xl p-8 md:p-12">
          <div className="mb-10 text-center">
            <h2 className="text-3xl font-bold text-white">How PhishNet Works</h2>
            <p className="mt-2 text-sm text-slate-400">
              A hardened multi-stage backend pipeline ensures reliable, tamper-resistant assessments.
            </p>
          </div>
          <div className="grid grid-cols-1 gap-8 md:grid-cols-3">
            {STEPS.map((step) => (
              <div key={step.num} className="relative rounded-2xl border border-slate-800 bg-navy-900/60 p-6">
                <span className="font-mono text-3xl font-extrabold text-blue-500/40">
                  {step.num}
                </span>
                <h3 className="mt-3 text-lg font-semibold text-white">{step.title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">{step.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Architecture / Trust Section */}
      <section id="security" className="relative z-10 mx-auto max-w-7xl px-6 pb-20 text-center">
        <div className="mx-auto max-w-2xl space-y-5">
          <h2 className="text-3xl font-bold text-white">Ready to inspect something suspicious?</h2>
          <p className="text-slate-400">
            Launch the live workspace to run real scans or explore five preloaded hackathon demo
            scenarios processed through the actual detection pipeline.
          </p>
          <div className="flex flex-wrap justify-center gap-4 pt-2">
            <button
              onClick={onScanNow}
              className="glow-blue inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 px-7 py-3.5 text-sm font-semibold text-white hover:brightness-110 transition"
            >
              Launch Message Scanner
              <ArrowRight className="h-4 w-4" />
            </button>
            <button
              onClick={onExploreDashboard}
              className="rounded-xl border border-slate-700 bg-navy-900/80 px-7 py-3.5 text-sm font-semibold text-slate-200 hover:border-cyan-500/50 transition"
            >
              Open Security Dashboard
            </button>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="relative z-10 border-t border-slate-800/70 bg-navy-950/90">
        <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-4 px-6 py-8 text-xs text-slate-500 sm:flex-row">
          <Logo />
          <p>
            PhishNet — AI-Powered Digital Fraud Detection Platform. All submitted content is treated
            as untrusted data.
          </p>
        </div>
      </footer>
    </div>
  );
}
