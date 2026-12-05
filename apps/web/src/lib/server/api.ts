import { dev } from '$app/env';
import { API_URL } from '$app/env/private';
import type { Cookies, RequestEvent } from '@sveltejs/kit';

export function getApiUrl(): string {
	const raw = API_URL || import.meta.env.VITE_API_URL || 'http://localhost:8080/api';
	return raw.replace(/\/+$/, '');
}

/**
 * Forwards trusted client metadata (real client IP, User-Agent, Origin) from the SvelteKit BFF
 * to the Go API so per-IP rate limiting and SOC 2 audit logs reflect the actual end user rather
 * than collapsing all traffic onto the SvelteKit server IP.
 */
export function buildBackendHeaders(
	event: Pick<RequestEvent, 'request' | 'url' | 'getClientAddress'>,
	extra: Record<string, string> = {}
): Record<string, string> {
	const headers: Record<string, string> = {
		Origin: event.url.origin,
		...extra
	};

	try {
		const clientIP = event.getClientAddress();
		if (clientIP) {
			headers['X-Forwarded-For'] = clientIP;
			headers['X-Real-IP'] = clientIP;
		}
	} catch {
		// getClientAddress may be unavailable in prerender/test contexts
	}

	const userAgent = event.request.headers.get('user-agent');
	if (userAgent) {
		headers['User-Agent'] = userAgent;
	}

	const requestId = event.request.headers.get('x-request-id');
	if (requestId) {
		headers['X-Request-ID'] = requestId;
	}

	return headers;
}

/**
 * Safely parses a backend error response without throwing if a gateway returns HTML or an empty body.
 */
export async function parseApiError(response: Response, fallback: string): Promise<string> {
	try {
		const contentType = response.headers.get('content-type') || '';
		if (contentType.includes('application/json')) {
			const data = await response.json();
			if (data && typeof data.error === 'string' && data.error.trim() !== '') {
				return data.error;
			}
			if (data && typeof data.message === 'string' && data.message.trim() !== '') {
				return data.message;
			}
		}
	} catch {
		// Fall back cleanly if body is truncated or non-JSON
	}
	return fallback;
}

export function setAuthCookies(cookies: Cookies, accessToken?: string, refreshToken?: string): void {
	const secure = !dev;

	if (accessToken) {
		cookies.set('access_token', accessToken, {
			path: '/',
			httpOnly: true,
			secure,
			sameSite: 'lax',
			maxAge: 15 * 60
		});
	}

	if (refreshToken) {
		cookies.set('refresh_token', refreshToken, {
			path: '/',
			httpOnly: true,
			secure,
			sameSite: 'lax',
			maxAge: 7 * 24 * 60 * 60
		});
	}
}

export function clearAuthCookies(cookies: Cookies): void {
	cookies.delete('access_token', { path: '/' });
	cookies.delete('refresh_token', { path: '/' });
}
