-- PhishNet Database Schema for Supabase (PostgreSQL)
-- Run this SQL in your Supabase project's SQL Editor.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS public.users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT UNIQUE NOT NULL,
    display_name TEXT,
    role TEXT NOT NULL DEFAULT 'analyst',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.scans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES public.users(id) ON DELETE SET NULL,
    scan_type TEXT NOT NULL CHECK (scan_type IN ('message', 'url', 'screenshot')),
    classification TEXT NOT NULL CHECK (classification IN ('SAFE', 'SUSPICIOUS', 'HIGH RISK')),
    risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
    confidence NUMERIC(4, 2) NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    threat_type TEXT NOT NULL,
    summary TEXT NOT NULL,
    impersonated_org TEXT,
    channel TEXT,
    input_preview TEXT NOT NULL DEFAULT '',
    extracted_text TEXT,
    indicators JSONB NOT NULL DEFAULT '[]'::jsonb,
    highlighted_spans JSONB NOT NULL DEFAULT '[]'::jsonb,
    risk_breakdown JSONB NOT NULL DEFAULT '{}'::jsonb,
    recommended_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
    extracted_urls JSONB NOT NULL DEFAULT '[]'::jsonb,
    extracted_phones JSONB NOT NULL DEFAULT '[]'::jsonb,
    url_details JSONB,
    visual_findings JSONB NOT NULL DEFAULT '[]'::jsonb,
    analysis_mode TEXT NOT NULL DEFAULT 'deterministic_only',
    ai_warning TEXT,
    ocr_engine TEXT,
    prompt_injection_detected BOOLEAN NOT NULL DEFAULT FALSE,
    is_demo BOOLEAN NOT NULL DEFAULT FALSE,
    demo_label TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indexes for fast filtering & analytics
CREATE INDEX IF NOT EXISTS idx_scans_created_at ON public.scans (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_classification ON public.scans (classification);
CREATE INDEX IF NOT EXISTS idx_scans_scan_type ON public.scans (scan_type);
CREATE INDEX IF NOT EXISTS idx_scans_is_demo ON public.scans (is_demo);

-- Enable Row Level Security (backend uses service_role key)
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scans ENABLE ROW LEVEL SECURITY;

-- Optional policy for authenticated users to read/delete only their own rows
CREATE POLICY "Users can view own scans"
    ON public.scans FOR SELECT
    USING (auth.uid() = user_id);

CREATE POLICY "Users can delete own scans"
    ON public.scans FOR DELETE
    USING (auth.uid() = user_id);
