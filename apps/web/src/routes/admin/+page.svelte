<script lang="ts">
	import { enhance } from '$app/forms';
	import type { ActionData, PageData } from './$types';
	import * as Card from '#lib/components/ui/card/index.ts';
	import * as Alert from '#lib/components/ui/alert/index.ts';
	import { Button } from '#lib/components/ui/button/index.ts';
	import Shield from '@lucide/svelte/icons/shield';
	import ArrowLeft from '@lucide/svelte/icons/arrow-left';
	import Users from '@lucide/svelte/icons/users';
	import FileText from '@lucide/svelte/icons/file-text';
	import CircleCheck from '@lucide/svelte/icons/circle-check';
	import CircleAlert from '@lucide/svelte/icons/circle-alert';

	let { data, form }: { data: PageData; form: ActionData } = $props();

	let activeTab = $state<'users' | 'audit'>('users');
	$effect(() => {
		activeTab = data.activeTab === 'audit' ? 'audit' : 'users';
	});

	const usersTotalPages = $derived(Math.max(1, Math.ceil((data.totalUsers ?? 0) / data.usersLimit)));
	const logsTotalPages = $derived(Math.max(1, Math.ceil((data.totalAuditLogs ?? 0) / data.logsLimit)));
</script>

<svelte:head>
	<title>Panel Administrator - Kelola Pengguna & Audit Logs</title>
	<meta name="description" content="Halaman manajemen pengguna dan audit trail kepatuhan SOC 2" />
</svelte:head>

<main class="min-h-screen bg-background p-4 sm:p-6 lg:p-8">
	<div class="mx-auto max-w-6xl space-y-6">
		<!-- Header Panel -->
		<div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
			<div class="space-y-1">
				<div class="inline-flex items-center gap-1.5 rounded-md bg-destructive/10 px-2.5 py-1 text-xs font-semibold text-destructive">
					<Shield class="size-3.5" />
					Area Terbatas (Granular PBAC: Admin Role)
				</div>
				<h1 class="text-2xl font-bold tracking-tight">Panel Administrasi Sistem</h1>
				<p class="text-sm text-muted-foreground">
					Manajemen pengguna terdaftar dan inspeksi catatan audit kepatuhan SOC 2 / GDPR secara real-time.
				</p>
			</div>

			<Button href="/dashboard" variant="outline" size="sm" class="w-fit">
				<ArrowLeft class="mr-2 size-4" />
				Kembali ke Dashboard
			</Button>
		</div>

		{#if form?.adminSuccess}
			<Alert.Root class="border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400">
				<CircleCheck class="size-4 text-emerald-600 dark:text-emerald-400" />
				<Alert.Title>Berhasil</Alert.Title>
				<Alert.Description>{form.adminSuccess}</Alert.Description>
			</Alert.Root>
		{/if}

		{#if form?.adminError}
			<Alert.Root variant="destructive">
				<CircleAlert class="size-4" />
				<Alert.Title>Gagal</Alert.Title>
				<Alert.Description>{form.adminError}</Alert.Description>
			</Alert.Root>
		{/if}

		<!-- Tab Navigation Buttons -->
		<div class="flex gap-2 border-b border-border">
			<a
				href={`?tab=users&usersPage=${data.usersPage}&logsPage=${data.logsPage}`}
				class="inline-flex items-center gap-2 border-b-2 px-4 py-2.5 text-sm font-semibold transition-colors {activeTab === 'users'
					? 'border-primary text-primary'
					: 'border-transparent text-muted-foreground hover:text-foreground'}"
			>
				<Users class="size-4" />
				Daftar Pengguna ({data.totalUsers ?? 0})
			</a>

			<a
				href={`?tab=audit&usersPage=${data.usersPage}&logsPage=${data.logsPage}`}
				class="inline-flex items-center gap-2 border-b-2 px-4 py-2.5 text-sm font-semibold transition-colors {activeTab === 'audit'
					? 'border-primary text-primary'
					: 'border-transparent text-muted-foreground hover:text-foreground'}"
			>
				<FileText class="size-4" />
				Security Audit Trail (SOC 2 / GDPR) ({data.totalAuditLogs ?? 0})
			</a>
		</div>

		{#if activeTab === 'users'}
			<!-- TAB 1: DAFTAR PENGGUNA -->
			<Card.Root>
				<Card.Header class="pb-3">
					<div class="flex items-center justify-between">
						<div class="flex items-center gap-2">
							<Users class="size-5 text-muted-foreground" />
							<Card.Title class="text-lg">Pengguna Terdaftar</Card.Title>
						</div>
						<span class="rounded-full bg-muted px-2.5 py-0.5 text-xs font-medium text-muted-foreground">
							Total: {data.totalUsers ?? 0} &bull; Hal. {data.usersPage} / {usersTotalPages}
						</span>
					</div>
				</Card.Header>

				<Card.Content class="space-y-4">
					<div class="relative overflow-x-auto rounded-lg border">
						<table class="w-full text-left text-sm">
							<thead class="bg-muted/50 text-xs uppercase text-muted-foreground">
								<tr>
									<th scope="col" class="px-4 py-3">Pengguna</th>
									<th scope="col" class="px-4 py-3">Role</th>
									<th scope="col" class="px-4 py-3">2FA (MFA)</th>
									<th scope="col" class="px-4 py-3">Token Version</th>
									<th scope="col" class="px-4 py-3">Status</th>
									<th scope="col" class="px-4 py-3">Terdaftar Sejak</th>
									<th scope="col" class="px-4 py-3 text-right">Aksi</th>
								</tr>
							</thead>
							<tbody class="divide-y divide-border">
								{#if data.users && data.users.length > 0}
									{#each data.users as user (user.id)}
										<tr class="transition-colors hover:bg-muted/30">
											<td class="px-4 py-3">
												<div class="font-medium text-foreground">{user.full_name || 'Tanpa Nama'}</div>
												<div class="font-mono text-xs text-muted-foreground">{user.email}</div>
											</td>
											<td class="px-4 py-3">
												<span
													class="inline-flex items-center rounded-full px-2 py-0.5 text-xs font-semibold capitalize {user.role === 'admin'
														? 'border border-destructive/20 bg-destructive/15 text-destructive'
														: 'border border-primary/20 bg-primary/10 text-primary'}"
												>
													{user.role}
												</span>
											</td>
											<td class="px-4 py-3">
												{#if user.mfa_enabled}
													<span class="inline-flex items-center rounded-full border border-emerald-500/20 bg-emerald-500/10 px-2 py-0.5 text-xs font-medium text-emerald-600 dark:text-emerald-400">
														Aktif
													</span>
												{:else}
													<span class="inline-flex items-center rounded-full bg-muted px-2 py-0.5 text-xs font-medium text-muted-foreground">
														Tidak
													</span>
												{/if}
											</td>
											<td class="px-4 py-3 font-mono text-xs font-bold text-muted-foreground">
												v{user.token_version ?? 1}
											</td>
											<td class="px-4 py-3">
												<span
													class="inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium capitalize {user.status === 'active'
														? 'border border-emerald-500/20 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
														: user.status === 'pending'
															? 'border border-amber-500/20 bg-amber-500/10 text-amber-600 dark:text-amber-400'
															: 'border border-destructive/20 bg-destructive/10 text-destructive'}"
												>
													{user.status}
												</span>
											</td>
											<td class="px-4 py-3 text-xs text-muted-foreground">
												{new Date(user.created_at).toLocaleDateString('id-ID', {
													day: 'numeric',
													month: 'short',
													year: 'numeric'
												})}
											</td>
											<td class="px-4 py-3 text-right">
												{#if user.id !== data.user.id && (user.status === 'active' || user.status === 'suspended')}
													<form action="?/updateStatus" method="POST" use:enhance class="inline">
														<input type="hidden" name="user_id" value={user.id} />
														<input
															type="hidden"
															name="status"
															value={user.status === 'active' ? 'suspended' : 'active'}
														/>
														<Button
															type="submit"
															size="sm"
															variant={user.status === 'active' ? 'destructive' : 'outline'}
															class="h-7 text-xs"
														>
															{user.status === 'active' ? 'Suspend' : 'Aktifkan'}
														</Button>
													</form>
												{:else}
													<span class="text-xs text-muted-foreground">-</span>
												{/if}
											</td>
										</tr>
									{/each}
								{:else}
									<tr>
										<td colspan="7" class="p-6 text-center text-sm text-muted-foreground">
											Belum ada data pengguna yang terdaftar.
										</td>
									</tr>
								{/if}
							</tbody>
						</table>
					</div>

					<div class="flex items-center justify-between pt-2">
						<Button
							href={`?tab=users&usersPage=${Math.max(1, data.usersPage - 1)}&logsPage=${data.logsPage}`}
							variant="outline"
							size="sm"
							aria-disabled={data.usersPage <= 1}
							class={data.usersPage <= 1 ? 'pointer-events-none opacity-50' : ''}
						>
							&larr; Sebelumnya
						</Button>
						<span class="text-xs text-muted-foreground">
							Halaman {data.usersPage} dari {usersTotalPages}
						</span>
						<Button
							href={`?tab=users&usersPage=${Math.min(usersTotalPages, data.usersPage + 1)}&logsPage=${data.logsPage}`}
							variant="outline"
							size="sm"
							aria-disabled={data.usersPage >= usersTotalPages}
							class={data.usersPage >= usersTotalPages ? 'pointer-events-none opacity-50' : ''}
						>
							Berikutnya &rarr;
						</Button>
					</div>
				</Card.Content>
			</Card.Root>
		{:else}
			<!-- TAB 2: AUDIT LOGS KEPATUHAN (SOC 2 COMPLIANCE) -->
			<Card.Root>
				<Card.Header class="pb-3">
					<div class="flex items-center justify-between">
						<div class="flex items-center gap-2">
							<FileText class="size-5 text-muted-foreground" />
							<div>
								<Card.Title class="text-lg">Catatan Audit Keamanan (Immutable Security Log)</Card.Title>
								<Card.Description class="text-xs">
									Catatan peristiwa mutasi keamanan permanen di database yang dilindungi trigger append-only.
								</Card.Description>
							</div>
						</div>
						<span class="rounded-full bg-muted px-2.5 py-0.5 text-xs font-medium text-muted-foreground">
							Total Log: {data.totalAuditLogs ?? 0} &bull; Hal. {data.logsPage} / {logsTotalPages}
						</span>
					</div>
				</Card.Header>

				<Card.Content class="space-y-4">
					<div class="relative overflow-x-auto rounded-lg border">
						<table class="w-full text-left text-sm">
							<thead class="bg-muted/50 text-xs uppercase text-muted-foreground">
								<tr>
									<th scope="col" class="px-3 py-2.5">Waktu</th>
									<th scope="col" class="px-3 py-2.5">Aktor</th>
									<th scope="col" class="px-3 py-2.5">Aksi (Security Event)</th>
									<th scope="col" class="px-3 py-2.5">Resource</th>
									<th scope="col" class="px-3 py-2.5">IP Address</th>
									<th scope="col" class="px-3 py-2.5">Status</th>
								</tr>
							</thead>
							<tbody class="divide-y divide-border">
								{#if data.auditLogs && data.auditLogs.length > 0}
									{#each data.auditLogs as log (log.id)}
										<tr class="transition-colors hover:bg-muted/30">
											<td class="whitespace-nowrap px-3 py-2.5 text-xs text-muted-foreground">
												{new Date(log.created_at).toLocaleString('id-ID', {
													day: '2-digit',
													month: 'short',
													hour: '2-digit',
													minute: '2-digit',
													second: '2-digit'
												})}
											</td>
											<td class="px-3 py-2.5">
												<div class="max-w-44 truncate text-xs font-medium text-foreground">
													{log.actor_email || 'Sistem / Anonim'}
												</div>
												{#if log.actor_role}
													<span class="text-[10px] uppercase text-muted-foreground">{log.actor_role}</span>
												{/if}
											</td>
											<td class="px-3 py-2.5 font-mono text-xs font-semibold text-foreground">
												{log.action}
											</td>
											<td class="px-3 py-2.5 text-xs capitalize text-muted-foreground">
												{log.resource_type}
											</td>
											<td class="px-3 py-2.5 font-mono text-xs text-muted-foreground">
												{log.ip_address || '-'}
											</td>
											<td class="px-3 py-2.5">
												{#if log.status === 'success'}
													<span class="inline-flex items-center gap-1 rounded-full border border-emerald-500/20 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-semibold text-emerald-600 dark:text-emerald-400">
														<CircleCheck class="size-3" />
														Success
													</span>
												{:else}
													<span class="inline-flex items-center gap-1 rounded-full border border-destructive/20 bg-destructive/10 px-2 py-0.5 text-[11px] font-semibold text-destructive">
														<CircleAlert class="size-3" />
														Failed
													</span>
												{/if}
											</td>
										</tr>
									{/each}
								{:else}
									<tr>
										<td colspan="6" class="p-6 text-center text-sm text-muted-foreground">
											Belum ada catatan audit log yang terekam.
										</td>
									</tr>
								{/if}
							</tbody>
						</table>
					</div>

					<div class="flex items-center justify-between pt-2">
						<Button
							href={`?tab=audit&usersPage=${data.usersPage}&logsPage=${Math.max(1, data.logsPage - 1)}`}
							variant="outline"
							size="sm"
							aria-disabled={data.logsPage <= 1}
							class={data.logsPage <= 1 ? 'pointer-events-none opacity-50' : ''}
						>
							&larr; Sebelumnya
						</Button>
						<span class="text-xs text-muted-foreground">
							Halaman {data.logsPage} dari {logsTotalPages}
						</span>
						<Button
							href={`?tab=audit&usersPage=${data.usersPage}&logsPage=${Math.min(logsTotalPages, data.logsPage + 1)}`}
							variant="outline"
							size="sm"
							aria-disabled={data.logsPage >= logsTotalPages}
							class={data.logsPage >= logsTotalPages ? 'pointer-events-none opacity-50' : ''}
						>
							Berikutnya &rarr;
						</Button>
					</div>
				</Card.Content>
			</Card.Root>
		{/if}
	</div>
</main>
