/** Returns a fresh regex instance — avoids shared /g lastIndex state bugs. */
export function fresh(re: RegExp): RegExp {
  return new RegExp(re.source, re.flags);
}

export const EMAIL = /[\w.+'-]+@[\w-]+\.[\w.]{2,}/g;

export const CREDIT_CARD = /\b(?:\d[ -]?){13,18}\d\b/g;

export const PHONE = /(?:\+\d{1,3}[\s.])?(?:\(?\d{2,5}\)?[\s.-]){1,3}\d{3,6}\b/g;

export const API_KEY =
  /\b(sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|xoxb-[A-Za-z0-9-]+|xoxp-[A-Za-z0-9-]+|AIza[A-Za-z0-9_-]{35}|AKIA[A-Z0-9]{16}|ey[A-Za-z0-9_-]{10,}\.ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/g;

export const BEARER = /Bearer\s+[A-Za-z0-9._~+/=-]{8,}/g;

export const PEM_BLOCK = /-----BEGIN [A-Z ]{1,40}-----[\s\S]*?-----END [A-Z ]{1,40}-----/gm;

export const PEM_HEADER = /-----BEGIN [A-Z ]{1,40}-----/g;

export const CREDENTIALS = /(password|passwd|secret|token|api[_\s]?key|apikey)\s*[:=]\s*(\S{4,})/gi;

export const CONNECTION_STRING =
  /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?|ftps?|sftp):\/\/[^\s"'>]{8,}/gi;

export const IP_ADDRESS =
  /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;

export const UK_NINO = /\b[A-CEGHJ-PR-TW-Z]{2}\d{6}[A-D]\b/gi;

export const UK_POSTCODE = /\b[A-Z]{1,2}\d{1,2}[A-Z]?\s?\d[A-Z]{2}\b/gi;

export const FILE_PATH =
  /(?:\/home\/|\/Users\/|C:\\Users\\)[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_./\\-]*)*/g;
