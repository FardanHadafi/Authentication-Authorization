import { defineEnvVars } from '@sveltejs/kit/env';

export const variables = defineEnvVars({
	API_URL: {
		public: false,
		static: false,
		schema: (value) => value?.trim() || undefined,
		description: 'Runtime Go backend API base URL (server-only)'
	}
});
