import 'package:material_ui/material_ui.dart';
import '../theme/kawalops_theme.dart';

class OfflineReconnectingBanner extends StatelessWidget {
  const OfflineReconnectingBanner({
    super.key,
    required this.visible,
    required this.reconnecting,
    this.onRetry,
  });

  final bool visible;
  final bool reconnecting;
  final VoidCallback? onRetry;

  @override
  Widget build(BuildContext context) {
    if (!visible) return const SizedBox.shrink();
    return Material(
      color: const Color(0xFF78350F),
      child: SafeArea(
        bottom: false,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
          child: Row(
            children: [
              const Icon(
                Icons.cloud_off_rounded,
                color: Color(0xFFFDE68A),
                size: 18,
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  reconnecting
                      ? 'Reconnecting to KawalOps Control Plane — showing cached data'
                      : 'Offline — showing last cached posture & findings',
                  style: const TextStyle(
                    color: Color(0xFFFEF3C7),
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
              if (onRetry != null)
                TextButton(
                  onPressed: onRetry,
                  style: TextButton.styleFrom(
                    foregroundColor: const Color(0xFFFDE68A),
                    padding: const EdgeInsets.symmetric(horizontal: 8),
                    minimumSize: const Size(0, 28),
                  ),
                  child: const Text('Retry'),
                ),
            ],
          ),
        ),
      ),
    );
  }
}

class SeverityPill extends StatelessWidget {
  const SeverityPill({super.key, required this.severity});

  final String severity;

  @override
  Widget build(BuildContext context) {
    final normalized = severity.toLowerCase();
    final Color tone;
    switch (normalized) {
      case 'critical':
        tone = KawalOpsPalette.critical;
      case 'high':
        tone = KawalOpsPalette.high;
      case 'medium':
        tone = KawalOpsPalette.medium;
      case 'low':
        tone = KawalOpsPalette.darkSignal;
      default:
        tone = KawalOpsPalette.darkMuted;
    }

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: tone.withValues(alpha: 0.14),
        border: Border.all(color: tone.withValues(alpha: 0.45)),
        borderRadius: BorderRadius.circular(6),
      ),
      child: Text(
        normalized.toUpperCase(),
        style: TextStyle(
          color: tone,
          fontSize: 10,
          fontWeight: FontWeight.w700,
          letterSpacing: 0.6,
        ),
      ),
    );
  }
}

class StatusPill extends StatelessWidget {
  const StatusPill({super.key, required this.status});

  final String status;

  @override
  Widget build(BuildContext context) {
    final normalized = status.toLowerCase();
    final label = normalized.replaceAll('_', ' ');
    final Color tone;
    if (normalized == 'active' ||
        normalized == 'resolved' ||
        normalized == 'verified' ||
        normalized == 'completed' ||
        normalized == 'ready') {
      tone = KawalOpsPalette.healthy;
    } else if (normalized == 'offline' ||
        normalized == 'revoked' ||
        normalized == 'failed' ||
        normalized == 'rejected') {
      tone = KawalOpsPalette.critical;
    } else if (normalized == 'accepted_risk' ||
        normalized == 'in_progress' ||
        normalized == 'rolled_back') {
      tone = KawalOpsPalette.medium;
    } else if (normalized == 'running' ||
        normalized == 'rendering' ||
        normalized == 'scanning' ||
        normalized == 'correlating' ||
        normalized == 'verifying' ||
        normalized == 'downloading' ||
        normalized == 'analyzing') {
      tone = KawalOpsPalette.darkSignal;
    } else {
      tone = Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.65);
    }

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: tone.withValues(alpha: 0.12),
        border: Border.all(color: tone.withValues(alpha: 0.4)),
        borderRadius: BorderRadius.circular(6),
      ),
      child: Text(
        label,
        style: TextStyle(
          color: tone,
          fontSize: 11,
          fontWeight: FontWeight.w600,
        ),
      ),
    );
  }
}

/// Authoritative Pessimistic Confirmation Dialog.
/// Holds an explicit loading spinner and locks cancel/confirm until Backend Rust confirms.
Future<bool> showPessimisticConfirmDialog({
  required BuildContext context,
  required String title,
  required String description,
  required String confirmLabel,
  required Future<void> Function() onConfirmAsync,
  bool destructive = true,
}) async {
  final result = await showDialog<bool>(
    context: context,
    barrierDismissible: false,
    builder: (dialogCtx) {
      var pending = false;
      String? errorText;

      return StatefulBuilder(
        builder: (ctx, setState) {
          return AlertDialog(
            title: Text(title, style: const TextStyle(fontSize: 16)),
            content: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(description, style: const TextStyle(fontSize: 13)),
                if (errorText != null) ...[
                  const SizedBox(height: 12),
                  Text(
                    errorText!,
                    style: const TextStyle(
                      color: KawalOpsPalette.critical,
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ],
              ],
            ),
            actions: [
              TextButton(
                onPressed: pending
                    ? null
                    : () => Navigator.of(dialogCtx).pop(false),
                child: const Text('Cancel'),
              ),
              FilledButton(
                style: destructive
                    ? FilledButton.styleFrom(
                        backgroundColor: KawalOpsPalette.critical,
                        foregroundColor: Colors.white,
                      )
                    : null,
                onPressed: pending
                    ? null
                    : () async {
                        setState(() {
                          pending = true;
                          errorText = null;
                        });
                        try {
                          await onConfirmAsync();
                          if (dialogCtx.mounted) {
                            Navigator.of(dialogCtx).pop(true);
                          }
                        } catch (err) {
                          if (ctx.mounted) {
                            setState(() {
                              pending = false;
                              errorText = err.toString();
                            });
                          }
                        }
                      },
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    if (pending) ...[
                      const SizedBox(
                        width: 14,
                        height: 14,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      ),
                      const SizedBox(width: 8),
                    ],
                    Text(confirmLabel),
                  ],
                ),
              ),
            ],
          );
        },
      );
    },
  );
  return result ?? false;
}

class QueueStageStepperCard extends StatelessWidget {
  const QueueStageStepperCard({
    super.key,
    required this.title,
    required this.subtitle,
    required this.status,
    this.stage,
    this.tierPriority,
    this.lastError,
    this.trailingBadge,
  });

  final String title;
  final String subtitle;
  final String status;
  final String? stage;
  final int? tierPriority;
  final String? lastError;
  final String? trailingBadge;

  static const _stages = <String>[
    'Menunggu Antrean',
    'Memverifikasi Aset',
    'Pemindaian Berjalan',
    'Korelasi Data',
    'Selesai',
  ];

  int _activeIndex() {
    final token = (stage ?? status).toLowerCase();
    if (token == 'completed' || token == 'ready') return 4;
    if (token == 'correlating') return 3;
    if (token == 'scanning' || token == 'analyzing' || token == 'running') {
      return 2;
    }
    if (token == 'verifying' || token == 'downloading') return 1;
    return 0;
  }

  @override
  Widget build(BuildContext context) {
    final failed = status == 'failed';
    final completed = status == 'completed';
    final activeIdx = _activeIndex();

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        title,
                        style: const TextStyle(
                          fontSize: 13,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        subtitle,
                        style: const TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 11,
                        ),
                      ),
                    ],
                  ),
                ),
                StatusPill(status: status),
              ],
            ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 7,
                    vertical: 2,
                  ),
                  decoration: BoxDecoration(
                    color: KawalOpsPalette.darkSignal.withValues(alpha: 0.12),
                    border: Border.all(
                      color: KawalOpsPalette.darkSignal.withValues(alpha: 0.45),
                    ),
                    borderRadius: BorderRadius.circular(5),
                  ),
                  child: const Text(
                    'Concurrency = 1',
                    style: TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 10,
                      fontWeight: FontWeight.w700,
                      color: KawalOpsPalette.darkSignal,
                    ),
                  ),
                ),
                if (tierPriority != null)
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 7,
                      vertical: 2,
                    ),
                    decoration: BoxDecoration(
                      border: Border.all(
                        color: Theme.of(context).dividerColor,
                      ),
                      borderRadius: BorderRadius.circular(5),
                    ),
                    child: Text(
                      'Priority $tierPriority',
                      style: const TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 10,
                      ),
                    ),
                  ),
                if (trailingBadge != null)
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 7,
                      vertical: 2,
                    ),
                    decoration: BoxDecoration(
                      color: KawalOpsPalette.healthy.withValues(alpha: 0.12),
                      border: Border.all(
                        color: KawalOpsPalette.healthy.withValues(alpha: 0.4),
                      ),
                      borderRadius: BorderRadius.circular(5),
                    ),
                    child: Text(
                      trailingBadge!,
                      style: const TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 10,
                        color: KawalOpsPalette.healthy,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
              ],
            ),
            const SizedBox(height: 10),
            for (var i = 0; i < _stages.length; i++)
              Padding(
                padding: const EdgeInsets.only(bottom: 4),
                child: Row(
                  children: [
                    Icon(
                      failed && i == activeIdx
                          ? Icons.cancel_outlined
                          : (completed || i < activeIdx)
                          ? Icons.check_circle_outline_rounded
                          : i == activeIdx
                          ? Icons.pending_outlined
                          : Icons.radio_button_unchecked_rounded,
                      size: 14,
                      color: failed && i == activeIdx
                          ? KawalOpsPalette.critical
                          : (completed || i < activeIdx)
                          ? KawalOpsPalette.healthy
                          : i == activeIdx
                          ? KawalOpsPalette.darkSignal
                          : Theme.of(
                              context,
                            ).colorScheme.onSurface.withValues(alpha: 0.45),
                    ),
                    const SizedBox(width: 8),
                    Text(
                      _stages[i],
                      style: TextStyle(
                        fontSize: 11,
                        fontWeight: (i == activeIdx || completed)
                            ? FontWeight.w700
                            : FontWeight.w400,
                      ),
                    ),
                  ],
                ),
              ),
            if (failed && lastError != null && lastError!.isNotEmpty) ...[
              const SizedBox(height: 6),
              Text(
                lastError!,
                style: const TextStyle(
                  fontSize: 11,
                  color: KawalOpsPalette.critical,
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
