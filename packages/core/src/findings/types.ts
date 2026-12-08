export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingCategory = 'security' | 'logic' | 'quality' | 'dependency' | 'secret';
export type FindingConfidence = 'high' | 'medium' | 'low';
export type FindingVerification = 'static' | 'live' | 'manual';
export type FindingSource = 'semgrep' | 'osv' | 'gitleaks' | 'engine' | 'claude';

export interface FindingLocation {
  file: string;
  startLine: number;
  endLine: number;
  snippet: string;
}

export interface Finding {
  id: string;
  title: string;
  severity: FindingSeverity;
  category: FindingCategory;
  confidence: FindingConfidence;
  verification: FindingVerification;
  endpointId?: string;
  location: FindingLocation;
  evidence: string;
  impact: string;
  recommendation: string;
  cwe?: string[];
  owasp?: string[];
  source: FindingSource;
  createdAt?: string;
}
