import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:skeletonizer/skeletonizer.dart';
import '../models/api_models.dart';
import '../state/app_providers.dart';
import '../state/auth_controller.dart';
import '../state/operations_controller.dart';
import '../theme/kawalops_theme.dart';
import '../widgets/common_widgets.dart';

class FindingDetailScreen extends ConsumerStatefulWidget {
  const FindingDetailScreen({super.key, required this.findingId});

  final String findingId;

  @override
  ConsumerState<FindingDetailScreen> createState() =>
      _FindingDetailScreenState();
}

class _FindingDetailScreenState extends ConsumerState<FindingDetailScreen> {
  String _locale = 'id';
  CopilotResult? _copilot;
  bool _loadingCopilot = true;
  bool _generatingCopilot = false;
  String? _copilotError;

  @override
  void initState() {
    super.initState();
    _loadSavedCopilot();
  }

  Future<void> _loadSavedCopilot() async {
    final token = ref.read(authProvider).token;
    if (token == null) return;
    setState(() {
      _loadingCopilot = true;
      _copilotError = null;
    });
    try {
      final res = await ref
          .read(apiClientProvider)
          .getSavedCopilot(
            token: token,
            findingId: widget.findingId,
            locale: _locale,
          );
      if (mounted) {
        setState(() {
          _copilot = res;
          _loadingCopilot = false;
        });
      }
    } catch (err) {
      if (mounted) {
        setState(() {
          _copilotError = err.toString();
          _loadingCopilot = false;
        });
      }
    }
  }

  Future<void> _generateCopilot(bool refresh) async {
    final token = ref.read(authProvider).token;
    if (token == null) return;
    setState(() {
      _generatingCopilot = true;
      _copilotError = null;
    });
    try {
      final res = await ref
          .read(apiClientProvider)
          .generateCopilot(
            token: token,
            findingId: widget.findingId,
            locale: _locale,
            refresh: refresh,
          );
      if (mounted) {
        setState(() {
          _copilot = res;
          _generatingCopilot = false;
        });
      }
    } catch (err) {
      if (mounted) {
        setState(() {
          _copilotError = err.toString();
          _generatingCopilot = false;
        });
      }
    }
  }

  Future<void> _openAcceptedRiskDialog(SecurityFinding finding) async {
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (dialogCtx) => _AcceptedRiskDialog(
        onConfirm: (reason) => ref
            .read(operationsProvider.notifier)
            .acceptRiskAuthoritative(
              findingId: finding.id,
              reason: reason,
            ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final ops = ref.watch(operationsProvider);
    final controller = ref.read(operationsProvider.notifier);
    final me = ref.watch(authProvider).me;
    final canTriage = me?.hasPermission('finding.triage') ?? false;
    final canDisposition = me?.hasPermission('finding.disposition') ?? false;

    final finding = ops.findings
        .where((f) => f.id == widget.findingId)
        .firstOrNull;

    return Scaffold(
      appBar: AppBar(title: const Text('Incident & Copilot Guidance')),
      body: finding == null
          ? const Center(child: Text('Finding not in current tenant cache.'))
          : ListView(
              padding: const EdgeInsets.all(16),
              children: [
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Wrap(
                          spacing: 8,
                          runSpacing: 6,
                          children: [
                            SeverityPill(severity: finding.severity),
                            StatusPill(status: finding.status),
                          ],
                        ),
                        const SizedBox(height: 10),
                        Text(
                          finding.title,
                          style: const TextStyle(
                            fontSize: 16,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                        const SizedBox(height: 8),
                        Text(
                          'Risk ${finding.contextualRiskScore.toStringAsFixed(1)} • '
                          'Exposure: ${finding.exposure} • '
                          'CVSS: ${finding.baseCvss?.toStringAsFixed(1) ?? 'N/A'}',
                          style: const TextStyle(
                            fontFamily: 'monospace',
                            fontSize: 11,
                          ),
                        ),
                        if (finding.reason != null &&
                            finding.reason!.isNotEmpty) ...[
                          const SizedBox(height: 10),
                          Text(
                            'Disposition reason: ${finding.reason}',
                            style: const TextStyle(fontSize: 12),
                          ),
                        ],
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 14),
                if (canTriage && finding.status != 'accepted_risk') ...[
                  const Text(
                    'Quick Triage (Optimistic UI)',
                    style: TextStyle(fontSize: 13, fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      for (final act in const [
                        ('open', 'Open'),
                        ('in_progress', 'In Progress'),
                        ('resolved', 'Resolved'),
                        ('false_positive', 'False Positive'),
                      ])
                        ChoiceChip(
                          label: Text(act.$2),
                          selected: finding.status == act.$1,
                          onSelected: finding.status == act.$1
                              ? null
                              : (_) => controller.triageFindingOptimistic(
                                  findingId: finding.id,
                                  nextStatus: act.$1,
                                ),
                        ),
                    ],
                  ),
                ],
                if (canDisposition) ...[
                  const SizedBox(height: 10),
                  OutlinedButton.icon(
                    onPressed: () => _openAcceptedRiskDialog(finding),
                    icon: const Icon(Icons.verified_user_outlined),
                    label: const Text('Accepted Risk (Authoritative)'),
                  ),
                ],
                const SizedBox(height: 18),
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Icon(
                              Icons.auto_awesome_outlined,
                              size: 18,
                              color: Theme.of(context).colorScheme.primary,
                            ),
                            const SizedBox(width: 8),
                            const Expanded(
                              child: Text(
                                'AI Security Copilot v1',
                                style: TextStyle(
                                  fontSize: 14,
                                  fontWeight: FontWeight.w700,
                                ),
                              ),
                            ),
                            SegmentedButton<String>(
                              segments: const [
                                ButtonSegment(value: 'id', label: Text('ID')),
                                ButtonSegment(value: 'en', label: Text('EN')),
                              ],
                              selected: {_locale},
                              onSelectionChanged: (next) {
                                setState(() => _locale = next.first);
                                _loadSavedCopilot();
                              },
                            ),
                          ],
                        ),
                        const SizedBox(height: 10),
                        if (canTriage)
                          FilledButton(
                            onPressed: _generatingCopilot
                                ? null
                                : () => _generateCopilot(_copilot != null),
                            child: Text(
                              _generatingCopilot
                                  ? 'Generating...'
                                  : (_copilot != null
                                        ? 'Refresh Guidance'
                                        : 'Generate Guidance'),
                            ),
                          ),
                        if (_copilotError != null) ...[
                          const SizedBox(height: 10),
                          Text(
                            _copilotError!,
                            style: const TextStyle(
                              color: KawalOpsPalette.critical,
                              fontSize: 12,
                            ),
                          ),
                        ],
                        const SizedBox(height: 12),
                        Skeletonizer(
                          enabled: _loadingCopilot,
                          child: _copilot == null
                              ? const Text(
                                  'Redacted finding metadata is summarized without exposing internal secrets or customer PII.',
                                  style: TextStyle(fontSize: 12),
                                )
                              : Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Text(
                                      '${_copilot!.provider}/${_copilot!.modelName} • '
                                      '${_copilot!.cacheHit ? 'Semantic Cache Hit' : 'Fresh Inference'}',
                                      style: const TextStyle(
                                        fontFamily: 'monospace',
                                        fontSize: 11,
                                      ),
                                    ),
                                    const SizedBox(height: 10),
                                    Text(
                                      _copilot!.summary,
                                      style: const TextStyle(
                                        fontSize: 13,
                                        fontWeight: FontWeight.w600,
                                      ),
                                    ),
                                    const SizedBox(height: 6),
                                    Text(
                                      _copilot!.priorityReason,
                                      style: const TextStyle(fontSize: 12),
                                    ),
                                    const SizedBox(height: 10),
                                    const Text(
                                      'Remediation Steps:',
                                      style: TextStyle(
                                        fontSize: 12,
                                        fontWeight: FontWeight.w700,
                                      ),
                                    ),
                                    const SizedBox(height: 4),
                                    for (
                                      var i = 0;
                                      i < _copilot!.remediationSteps.length;
                                      i++
                                    )
                                      Padding(
                                        padding: const EdgeInsets.only(
                                          bottom: 4,
                                        ),
                                        child: Text(
                                          '${i + 1}. ${_copilot!.remediationSteps[i]}',
                                          style: const TextStyle(fontSize: 12),
                                        ),
                                      ),
                                    if (_copilot!.configSnippet != null) ...[
                                      const SizedBox(height: 10),
                                      Container(
                                        width: double.infinity,
                                        padding: const EdgeInsets.all(10),
                                        decoration: BoxDecoration(
                                          borderRadius: BorderRadius.circular(
                                            8,
                                          ),
                                          border: Border.all(
                                            color: Theme.of(
                                              context,
                                            ).dividerColor,
                                          ),
                                        ),
                                        child: Column(
                                          crossAxisAlignment:
                                              CrossAxisAlignment.start,
                                          children: [
                                            Row(
                                              mainAxisAlignment:
                                                  MainAxisAlignment
                                                      .spaceBetween,
                                              children: [
                                                const Text(
                                                  'Patch / Command Snippet',
                                                  style: TextStyle(
                                                    fontFamily: 'monospace',
                                                    fontSize: 11,
                                                  ),
                                                ),
                                                IconButton(
                                                  tooltip: 'Copy snippet',
                                                  icon: const Icon(
                                                    Icons.copy,
                                                    size: 16,
                                                  ),
                                                  onPressed: () {
                                                    Clipboard.setData(
                                                      ClipboardData(
                                                        text: _copilot!
                                                            .configSnippet!,
                                                      ),
                                                    );
                                                    ScaffoldMessenger.of(
                                                      context,
                                                    ).showSnackBar(
                                                      const SnackBar(
                                                        content: Text(
                                                          'Snippet copied to clipboard',
                                                        ),
                                                      ),
                                                    );
                                                  },
                                                ),
                                              ],
                                            ),
                                            Text(
                                              _copilot!.configSnippet!,
                                              style: const TextStyle(
                                                fontFamily: 'monospace',
                                                fontSize: 11,
                                              ),
                                            ),
                                          ],
                                        ),
                                      ),
                                    ],
                                  ],
                                ),
                        ),
                      ],
                    ),
                  ),
                ),
              ],
            ),
    );
  }
}

class _AcceptedRiskDialog extends StatefulWidget {
  const _AcceptedRiskDialog({required this.onConfirm});

  final Future<SecurityFinding> Function(String reason) onConfirm;

  @override
  State<_AcceptedRiskDialog> createState() => _AcceptedRiskDialogState();
}

class _AcceptedRiskDialogState extends State<_AcceptedRiskDialog> {
  final _reasonCtrl = TextEditingController();
  bool _pending = false;
  String? _errMsg;

  @override
  void dispose() {
    _reasonCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('Confirm Accepted Risk'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'Requires authoritative Backend confirmation and writes to immutable audit logs.',
            style: TextStyle(fontSize: 12),
          ),
          const SizedBox(height: 12),
          TextField(
            controller: _reasonCtrl,
            minLines: 2,
            maxLines: 4,
            onChanged: (_) => setState(() {}),
            decoration: const InputDecoration(
              labelText: 'Justification (min. 8 characters)',
              border: OutlineInputBorder(),
            ),
          ),
          if (_errMsg != null) ...[
            const SizedBox(height: 10),
            Text(
              _errMsg!,
              style: const TextStyle(
                color: KawalOpsPalette.critical,
                fontSize: 12,
              ),
            ),
          ],
        ],
      ),
      actions: [
        TextButton(
          onPressed: _pending ? null : () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: _pending || _reasonCtrl.text.trim().length < 8
              ? null
              : () async {
                  final navigator = Navigator.of(context);
                  setState(() {
                    _pending = true;
                    _errMsg = null;
                  });
                  try {
                    await widget.onConfirm(_reasonCtrl.text.trim());
                    if (mounted) {
                      navigator.pop();
                    }
                  } catch (e) {
                    if (mounted) {
                      setState(() {
                        _pending = false;
                        _errMsg = e.toString();
                      });
                    }
                  }
                },
          child: _pending
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Record Accepted Risk'),
        ),
      ],
    );
  }
}
