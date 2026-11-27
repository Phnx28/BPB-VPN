import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:bpb/models/cf_account.dart';
import 'package:bpb/models/settings.dart';
import 'package:bpb/services/cloudflare_api.dart';
import 'package:bpb/state/app_state.dart';
import 'package:bpb/ui/setup_wizard.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';

const _secureStorageChannel = MethodChannel(
  'plugins.it_nomads.com/flutter_secure_storage',
);
const _desktopChannel = MethodChannel('bpb/desktop');
const _fakeToken =
    'cfut_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78St90Uv12Wx34a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6';
const _lockedMessage =
    'The system keyring is locked, so BPB cannot save your Cloudflare account. '
    'Unlock it and try again.';

/// In-memory fake for Linux Secret Service via flutter_secure_storage's MethodChannel.
class _FakeSecretService {
  final Map<String, String> store = {};
  bool lockWrites = false;
  bool lockAccountWriteOnly = false;
  String? writeErrorCode;
  int probeWrites = 0;
  int accountWrites = 0;

  Future<Object?> handleCall(MethodCall call) async {
    final args = (call.arguments as Map?)?.cast<Object?, Object?>() ?? const {};
    final key = args['key'] as String?;
    switch (call.method) {
      case 'read':
        return key == null ? null : store[key];
      case 'write':
        final value = args['value'] as String?;
        if (key == 'secretStorageProbe') {
          probeWrites++;
          if (writeErrorCode != null) {
            throw PlatformException(
              code: writeErrorCode!,
              message: writeErrorCode,
            );
          }
          if (lockWrites) {
            throw PlatformException(
              code: 'KeyringLocked',
              message: 'KeyringLocked',
            );
          }
        } else if (key == 'cloudflareAccounts') {
          accountWrites++;
          if (writeErrorCode != null) {
            throw PlatformException(
              code: writeErrorCode!,
              message: writeErrorCode,
            );
          }
          if (lockWrites || lockAccountWriteOnly) {
            throw PlatformException(
              code: 'KeyringLocked',
              message: 'KeyringLocked',
            );
          }
        } else if (lockWrites) {
          throw PlatformException(
            code: 'KeyringLocked',
            message: 'KeyringLocked',
          );
        }
        if (key != null && value != null) store[key] = value;
        return null;
      case 'delete':
        if (key != null) store.remove(key);
        return null;
      case 'containsKey':
        return key != null && store.containsKey(key);
      case 'readAll':
        return Map<String, String>.from(store);
      case 'deleteAll':
        store.clear();
        return null;
      default:
        return null;
    }
  }
}

class _FakeDesktopChannel {
  int unlockCalls = 0;
  Future<bool> Function()? onUnlock;

  Future<Object?> handleCall(MethodCall call) async {
    if (call.method == 'unlockKeyring') {
      unlockCalls++;
      return await (onUnlock?.call() ?? Future.value(false));
    }
    return null;
  }
}

class _FakeCloudflareAppState extends AppState {
  _FakeCloudflareAppState({this.onAfterDeploy});

  void Function(WorkerType type, int deployCount)? onAfterDeploy;

  final List<({String accountId, WorkerType type, String uuid})> deployCalls =
      [];
  final List<({String accountId, List<Deployment> deployments})> deleteCalls =
      [];
  int checkTokenCalls = 0;
  int warpCalls = 0;
  int masqueCalls = 0;

  int deployCountOf(WorkerType type) =>
      deployCalls.where((c) => c.type == type).length;

  int get deletedDeploymentCount =>
      deleteCalls.fold(0, (sum, c) => sum + c.deployments.length);

  @override
  Future<void> refreshUsage() async {}

  @override
  Future<void> refreshLocalIps() async {}

  @override
  Future<({String token, String email, List<CfAccount> accounts})> checkCfToken(
    String token,
  ) async {
    checkTokenCalls++;
    return (
      token: token.trim(),
      email: 'user@example.com',
      accounts: const [CfAccount('acc-1', 'Primary')],
    );
  }

  @override
  Future<Deployment> deployFresh({
    required String token,
    required String accountId,
    required WorkerType type,
    required String uuid,
  }) async {
    deployCalls.add((accountId: accountId, type: type, uuid: uuid));
    final n = deployCalls.length;
    onAfterDeploy?.call(type, n);
    return Deployment(
      type: type,
      name: '${type.name}-$n',
      host: type == WorkerType.pages
          ? '${type.name}-$n.pages.dev'
          : '${type.name}-$n.me.workers.dev',
      version: CloudflareApi.workerVersion,
    );
  }

  @override
  Future<void> deleteFresh({
    required String token,
    required String accountId,
    required List<Deployment> deployments,
  }) async {
    deleteCalls.add((accountId: accountId, deployments: deployments));
  }

  @override
  Future<void> renewWarpAccount() async {
    warpCalls++;
  }

  @override
  Future<void> renewMasqueAccount() async {
    masqueCalls++;
  }
}

void main() {
  late _FakeSecretService secretService;
  late _FakeDesktopChannel desktopChannel;

  Future<_FakeCloudflareAppState> createState(
    WidgetTester tester, {
    Map<String, String> initialSecrets = const {},
    void Function(WorkerType type, int deployCount)? onAfterDeploy,
  }) async {
    SharedPreferences.setMockInitialValues({});
    secretService.store
      ..clear()
      ..addAll(initialSecrets);

    final state = _FakeCloudflareAppState(onAfterDeploy: onAfterDeploy);
    await state.init();
    return state;
  }

  Future<void> pumpWizard(
    WidgetTester tester,
    AppState state, {
    bool addingAccount = false,
  }) async {
    tester.view.physicalSize = const Size(1080, 2400);
    tester.view.devicePixelRatio = 3;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(
      AppScope(
        state: state,
        child: MaterialApp(home: SetupWizard(addingAccount: addingAccount)),
      ),
    );
  }

  /// Replaces the widget tree and disposes [state] before Flutter checks for pending timers.
  Future<void> disposeWizardAndState(WidgetTester tester, AppState state) async {
    await tester.pumpWidget(const SizedBox.shrink());
    state.dispose();
  }

  Future<void> advanceToInstallStep(WidgetTester tester) async {
    await tester.tap(find.text('Yes'));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField), _fakeToken);
    await tester.tap(find.text('Next'));
    await tester.pumpAndSettle();
    expect(find.text('Install'), findsOneWidget);
  }

  setUp(() {
    secretService = _FakeSecretService();
    desktopChannel = _FakeDesktopChannel();
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      _secureStorageChannel,
      secretService.handleCall,
    );
    messenger.setMockMethodCallHandler(
      _desktopChannel,
      desktopChannel.handleCall,
    );
    messenger.setMockMethodCallHandler(
      const MethodChannel('bpb/state'),
      (_) async => null,
    );
    messenger.setMockMethodCallHandler(
      const MethodChannel('bpb/core'),
      (_) async => null,
    );
  });

  tearDown(() {
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(_secureStorageChannel, null);
    messenger.setMockMethodCallHandler(_desktopChannel, null);
    messenger.setMockMethodCallHandler(const MethodChannel('bpb/state'), null);
    messenger.setMockMethodCallHandler(const MethodChannel('bpb/core'), null);
  });

  testWidgets('preflight KeyringLocked prevents any remote deployment and recovers on retry', (
    tester,
  ) async {
    secretService.lockWrites = true;
    final state = await createState(tester);
    await pumpWizard(tester, state);
    await advanceToInstallStep(tester);

    await tester.tap(find.text('Install'));
    await tester.pumpAndSettle();

    expect(secretService.probeWrites, 1);
    expect(secretService.accountWrites, 0);
    expect(state.deployCalls, isEmpty);
    expect(state.warpCalls, 0);
    expect(state.masqueCalls, 0);
    expect(state.deleteCalls, isEmpty);
    expect(state.cfAccounts, isEmpty);
    expect(state.setupInProgress, isFalse);
    expect(find.text(_lockedMessage), findsOneWidget);
    expect(find.text('Install'), findsOneWidget);

    // Unlock keyring and run Install again: preflight passes and setup completes once.
    secretService.lockWrites = false;
    await tester.tap(find.text('Install'));
    await tester.pumpAndSettle();

    expect(secretService.probeWrites, 2);
    expect(secretService.accountWrites, 1);
    expect(state.deployCountOf(WorkerType.workers), 1);
    expect(state.deployCountOf(WorkerType.pages), 1);
    expect(state.warpCalls, 1);
    expect(state.masqueCalls, 1);
    expect(state.deleteCalls, isEmpty);
    expect(state.cfAccounts, hasLength(1));
    expect(secretService.store.containsKey('cloudflareAccounts'), isTrue);
    expect(find.text("You're all set"), findsOneWidget);
    await disposeWizardAndState(tester, state);
  });

  testWidgets('locked save after both deployments retries save only and preserves remote counts', (
    tester,
  ) async {
    final state = await createState(
      tester,
      onAfterDeploy: (_, count) {
        if (count == 2) {
          secretService.lockAccountWriteOnly = true;
        }
      },
    );
    await pumpWizard(tester, state);
    await advanceToInstallStep(tester);

    await tester.tap(find.text('Install'));
    await tester.pumpAndSettle();

    // Both Cloudflare deployments succeeded; only saving to Secret Service failed.
    expect(state.deployCountOf(WorkerType.workers), 1);
    expect(state.deployCountOf(WorkerType.pages), 1);
    expect(state.warpCalls, 1);
    expect(state.masqueCalls, 1);
    expect(state.deleteCalls, isEmpty);
    expect(secretService.accountWrites, 1);
    expect(state.cfAccounts, isEmpty);
    expect(secretService.store.containsKey('cloudflareAccounts'), isFalse);
    expect(find.text(_lockedMessage), findsOneWidget);
    expect(
      find.text(
        'Workers and Pages are deployed, but not saved on this device. '
        'To finish without saving, delete both from Cloudflare.',
      ),
      findsOneWidget,
    );
    expect(find.text('Retry saving'), findsOneWidget);
    expect(find.text('Delete deployments and skip'), findsOneWidget);
    expect(find.text('Retry'), findsNothing);

    // Retrying while still locked only retries the save, without redeploying or deleting.
    await tester.tap(find.text('Retry saving'));
    await tester.pumpAndSettle();

    expect(secretService.accountWrites, 2);
    expect(state.deployCountOf(WorkerType.workers), 1);
    expect(state.deployCountOf(WorkerType.pages), 1);
    expect(state.warpCalls, 1);
    expect(state.masqueCalls, 1);
    expect(state.deleteCalls, isEmpty);
    expect(state.cfAccounts, isEmpty);
    expect(find.text(_lockedMessage), findsOneWidget);

    // Unlocking and tapping Retry saving saves once and finishes without new deploys or deletes.
    secretService.lockAccountWriteOnly = false;
    await tester.tap(find.text('Retry saving'));
    await tester.pumpAndSettle();

    expect(secretService.accountWrites, 3);
    expect(state.deployCountOf(WorkerType.workers), 1);
    expect(state.deployCountOf(WorkerType.pages), 1);
    expect(state.warpCalls, 1);
    expect(state.masqueCalls, 1);
    expect(state.deleteCalls, isEmpty);
    expect(state.cfAccounts, hasLength(1));
    expect(state.cfAccounts.single.isComplete, isTrue);
    expect(secretService.store.containsKey('cloudflareAccounts'), isTrue);
    expect(find.text("You're all set"), findsOneWidget);

    await tester.tap(find.text('Start using BPB'));
    await tester.pumpAndSettle();
    expect(state.needsSetup, isFalse);
    await disposeWizardAndState(tester, state);
  });

  testWidgets('Skip for now after locked save cleans up remote deployments', (
    tester,
  ) async {
    final state = await createState(
      tester,
      onAfterDeploy: (_, count) {
        if (count == 2) {
          secretService.lockAccountWriteOnly = true;
        }
      },
    );
    await pumpWizard(tester, state);
    await advanceToInstallStep(tester);

    await tester.tap(find.text('Install'));
    await tester.pumpAndSettle();

    expect(state.deployCountOf(WorkerType.workers), 1);
    expect(state.deployCountOf(WorkerType.pages), 1);
    expect(state.deleteCalls, isEmpty);
    expect(find.text(_lockedMessage), findsOneWidget);

    await tester.tap(find.text('Delete deployments and skip'));
    await tester.pumpAndSettle();

    expect(state.deleteCalls, hasLength(1));
    expect(state.deletedDeploymentCount, 2);
    expect(
      state.deleteCalls.single.deployments.map((d) => d.type).toSet(),
      {WorkerType.workers, WorkerType.pages},
    );
    expect(state.cfAccounts, isEmpty);
    expect(find.text('Almost done'), findsOneWidget);
    await disposeWizardAndState(tester, state);
  });

  testWidgets('account save failure neither publishes nor cleans previous assets', (
    tester,
  ) async {
    const existing = SavedCfAccount(
      id: 'acc-1',
      name: 'Primary',
      token: 'old-token',
      email: 'old@example.com',
      uuid: 'old-uuid',
      deployments: [
        Deployment(
          type: WorkerType.workers,
          name: 'old-wk',
          host: 'old-wk.me.workers.dev',
          version: CloudflareApi.workerVersion,
        ),
        Deployment(
          type: WorkerType.pages,
          name: 'old-pg',
          host: 'old-pg.pages.dev',
          version: CloudflareApi.workerVersion,
        ),
      ],
    );
    final initialJson = jsonEncode([existing.toJson()]);

    final state = await createState(
      tester,
      initialSecrets: {'cloudflareAccounts': initialJson},
      onAfterDeploy: (_, count) {
        if (count == 2) {
          secretService.lockAccountWriteOnly = true;
        }
      },
    );
    expect(state.selected?.deployment.name, 'old-wk');

    var notifications = 0;
    state.addListener(() => notifications++);

    await pumpWizard(tester, state, addingAccount: true);
    await advanceToInstallStep(tester);

    await tester.tap(find.text('Install'));
    await tester.pumpAndSettle();

    // New deploys exist remotely, but save failed: previous account stays intact and uncleaned.
    expect(state.deployCountOf(WorkerType.workers), 1);
    expect(state.deployCountOf(WorkerType.pages), 1);
    expect(state.deleteCalls, isEmpty);
    expect(state.cfAccounts.single.token, 'old-token');
    expect(
      state.cfAccounts.single.deployments.map((d) => d.name),
      ['old-wk', 'old-pg'],
    );
    expect(state.selected?.deployment.name, 'old-wk');
    expect(secretService.store['cloudflareAccounts'], initialJson);
    expect(notifications, 0);
    expect(find.text(_lockedMessage), findsOneWidget);

    // Unlock and Retry saving: publishes replacement and deletes only the two previous assets.
    secretService.lockAccountWriteOnly = false;
    await tester.tap(find.text('Retry saving'));
    await tester.pumpAndSettle();

    expect(state.deployCountOf(WorkerType.workers), 1);
    expect(state.deployCountOf(WorkerType.pages), 1);
    expect(state.deleteCalls, hasLength(1));
    expect(state.deletedDeploymentCount, 2);
    expect(
      state.deleteCalls.single.deployments.map((d) => d.name),
      ['old-wk', 'old-pg'],
    );
    expect(state.cfAccounts.single.token, _fakeToken);
    expect(
      state.cfAccounts.single.deployments.map((d) => d.name),
      ['workers-1', 'pages-2'],
    );
    expect(notifications, greaterThan(0));
    expect(find.text("You're all set"), findsOneWidget);
    await disposeWizardAndState(tester, state);
  });

  test('AppState.addCfAccount keeps previous account and skips cleanup on KeyringLocked', () async {
    SharedPreferences.setMockInitialValues({});
    const existing = SavedCfAccount(
      id: 'acc-1',
      name: 'Primary',
      token: 'old-token',
      email: 'old@example.com',
      uuid: 'old-uuid',
      deployments: [
        Deployment(
          type: WorkerType.workers,
          name: 'old-wk',
          host: 'old-wk.me.workers.dev',
          version: CloudflareApi.workerVersion,
        ),
        Deployment(
          type: WorkerType.pages,
          name: 'old-pg',
          host: 'old-pg.pages.dev',
          version: CloudflareApi.workerVersion,
        ),
      ],
    );
    final initialJson = jsonEncode([existing.toJson()]);
    secretService.store['cloudflareAccounts'] = initialJson;

    final state = _FakeCloudflareAppState();
    await state.init();
    try {
      var notifications = 0;
      state.addListener(() => notifications++);

      secretService.lockAccountWriteOnly = true;
      await expectLater(
        state.addCfAccount(
          token: _fakeToken,
          email: 'new@example.com',
          account: const CfAccount('acc-1', 'Primary'),
          uuid: 'new-uuid',
          deployments: const [
            Deployment(
              type: WorkerType.workers,
              name: 'new-wk',
              host: 'new-wk.me.workers.dev',
              version: CloudflareApi.workerVersion,
            ),
            Deployment(
              type: WorkerType.pages,
              name: 'new-pg',
              host: 'new-pg.pages.dev',
              version: CloudflareApi.workerVersion,
            ),
          ],
        ),
        throwsA(
          isA<StateError>().having((e) => e.message, 'message', _lockedMessage),
        ),
      );

      expect(notifications, 0);
      expect(state.deleteCalls, isEmpty);
      expect(state.cfAccounts.single.token, 'old-token');
      expect(secretService.store['cloudflareAccounts'], initialJson);
    } finally {
      state.dispose();
    }
  });

  test('AppState classifies KeyringLocked as KeyringLockedError and other failures as StateError', () async {
    SharedPreferences.setMockInitialValues({});
    final state = _FakeCloudflareAppState();
    await state.init();
    try {
      secretService.lockWrites = true;
      await expectLater(
        state.checkSecretStorage(),
        throwsA(isA<KeyringLockedError>()),
      );

      secretService
        ..lockWrites = false
        ..writeErrorCode = 'Libsecret error';
      await expectLater(
        state.checkSecretStorage(),
        throwsA(
          isA<StateError>().having(
            (e) => e is KeyringLockedError,
            'is KeyringLockedError',
            isFalse,
          ),
        ),
      );
    } finally {
      state.dispose();
    }
  }, skip: !Platform.isLinux);

  testWidgets('preflight Unlock keyring succeeds natively and runs preflight + deploy once', (
    tester,
  ) async {
    secretService.lockWrites = true;
    desktopChannel.onUnlock = () async {
      secretService.lockWrites = false;
      return true;
    };
    final state = await createState(tester);
    await pumpWizard(tester, state);
    await advanceToInstallStep(tester);

    // Install detects lock without proactively calling native unlock (avoids duplicate prompt).
    await tester.tap(find.text('Install'));
    await tester.pumpAndSettle();

    expect(desktopChannel.unlockCalls, 0);
    expect(secretService.probeWrites, 1);
    expect(state.deployCalls, isEmpty);
    expect(find.text('Unlock keyring'), findsOneWidget);
    expect(find.textContaining('Passwords and Keys'), findsOneWidget);

    // Tapping Unlock keyring opens native prompt once, then auto-runs preflight and setup once.
    await tester.tap(find.text('Unlock keyring'));
    await tester.pumpAndSettle();

    expect(desktopChannel.unlockCalls, 1);
    expect(secretService.probeWrites, 2);
    expect(secretService.accountWrites, 1);
    expect(state.deployCountOf(WorkerType.workers), 1);
    expect(state.deployCountOf(WorkerType.pages), 1);
    expect(state.warpCalls, 1);
    expect(state.masqueCalls, 1);
    expect(state.deleteCalls, isEmpty);
    expect(state.cfAccounts, hasLength(1));
    expect(find.text("You're all set"), findsOneWidget);
    await disposeWizardAndState(tester, state);
  }, skip: !Platform.isLinux);

  testWidgets('preflight Unlock keyring dismissed or still locked never deploys and shows manual fallback', (
    tester,
  ) async {
    secretService.lockWrites = true;
    desktopChannel.onUnlock = () async => false;
    final state = await createState(tester);
    await pumpWizard(tester, state);
    await advanceToInstallStep(tester);

    await tester.tap(find.text('Install'));
    await tester.pumpAndSettle();

    // Native prompt dismissed/unavailable -> false: no deploy, manual fallback shown.
    await tester.tap(find.text('Unlock keyring'));
    await tester.pumpAndSettle();

    expect(desktopChannel.unlockCalls, 1);
    expect(secretService.probeWrites, 1);
    expect(state.deployCalls, isEmpty);
    expect(state.warpCalls, 0);
    expect(state.masqueCalls, 0);
    expect(state.setupInProgress, isFalse);
    expect(find.text(_lockedMessage), findsOneWidget);
    expect(find.textContaining('Could not unlock the keyring automatically'), findsOneWidget);
    expect(find.text('Unlock keyring'), findsOneWidget);

    // Native reports true, yet keyring remains locked: bounded to 1 attempt per click, no deploy.
    desktopChannel.onUnlock = () async => true;
    await tester.tap(find.text('Unlock keyring'));
    await tester.pumpAndSettle();

    expect(desktopChannel.unlockCalls, 2);
    expect(secretService.probeWrites, 2);
    expect(state.deployCalls, isEmpty);
    expect(state.warpCalls, 0);
    expect(state.masqueCalls, 0);
    expect(state.setupInProgress, isFalse);
    expect(find.textContaining('Could not unlock the keyring automatically'), findsOneWidget);
    await disposeWizardAndState(tester, state);
  }, skip: !Platform.isLinux);

  testWidgets('post-deploy Unlock keyring saves without redeploying and handles dismiss safely', (
    tester,
  ) async {
    final state = await createState(
      tester,
      onAfterDeploy: (_, count) {
        if (count == 2) {
          secretService.lockAccountWriteOnly = true;
        }
      },
    );
    await pumpWizard(tester, state);
    await advanceToInstallStep(tester);

    await tester.tap(find.text('Install'));
    await tester.pumpAndSettle();

    expect(state.deployCountOf(WorkerType.workers), 1);
    expect(state.deployCountOf(WorkerType.pages), 1);
    expect(secretService.accountWrites, 1);
    expect(desktopChannel.unlockCalls, 0);
    expect(find.text('Unlock keyring'), findsOneWidget);
    expect(find.text('Retry saving'), findsOneWidget);
    expect(find.text('Delete deployments and skip'), findsOneWidget);

    // Dismissed native unlock: no redeploy, no delete, manual fallback shown.
    desktopChannel.onUnlock = () async => false;
    await tester.tap(find.text('Unlock keyring'));
    await tester.pumpAndSettle();

    expect(desktopChannel.unlockCalls, 1);
    expect(secretService.accountWrites, 1);
    expect(state.deployCountOf(WorkerType.workers), 1);
    expect(state.deployCountOf(WorkerType.pages), 1);
    expect(state.deleteCalls, isEmpty);
    expect(find.textContaining('Could not unlock the keyring automatically'), findsOneWidget);

    // Native unlock reports true while still locked: tries save once, no redeploy, no second prompt.
    desktopChannel.onUnlock = () async => true;
    await tester.tap(find.text('Unlock keyring'));
    await tester.pumpAndSettle();

    expect(desktopChannel.unlockCalls, 2);
    expect(secretService.accountWrites, 2);
    expect(state.deployCountOf(WorkerType.workers), 1);
    expect(state.deployCountOf(WorkerType.pages), 1);
    expect(state.deleteCalls, isEmpty);

    // Native unlock succeeds and unlocks storage: saves once without redeploying and finishes.
    desktopChannel.onUnlock = () async {
      secretService.lockAccountWriteOnly = false;
      return true;
    };
    await tester.tap(find.text('Unlock keyring'));
    await tester.pumpAndSettle();

    expect(desktopChannel.unlockCalls, 3);
    expect(secretService.accountWrites, 3);
    expect(state.deployCountOf(WorkerType.workers), 1);
    expect(state.deployCountOf(WorkerType.pages), 1);
    expect(state.warpCalls, 1);
    expect(state.masqueCalls, 1);
    expect(state.deleteCalls, isEmpty);
    expect(state.cfAccounts, hasLength(1));
    expect(find.text("You're all set"), findsOneWidget);
    await disposeWizardAndState(tester, state);
  }, skip: !Platform.isLinux);

  testWidgets('non-lock storage error does not offer Unlock keyring', (tester) async {
    secretService.writeErrorCode = 'Libsecret error';
    final state = await createState(tester);
    await pumpWizard(tester, state);
    await advanceToInstallStep(tester);

    await tester.tap(find.text('Install'));
    await tester.pumpAndSettle();

    expect(desktopChannel.unlockCalls, 0);
    expect(state.deployCalls, isEmpty);
    expect(find.text('Unlock keyring'), findsNothing);
    expect(find.text('Install'), findsOneWidget);
    await disposeWizardAndState(tester, state);
  }, skip: !Platform.isLinux);

  testWidgets('pending Unlock keyring disables concurrent clicks and unmounting prevents deploy', (
    tester,
  ) async {
    final pendingUnlock = Completer<bool>();
    secretService.lockWrites = true;
    desktopChannel.onUnlock = () {
      secretService.lockWrites = false;
      return pendingUnlock.future;
    };
    final state = await createState(tester);
    await pumpWizard(tester, state);
    await advanceToInstallStep(tester);

    await tester.tap(find.text('Install'));
    await tester.pumpAndSettle();

    await tester.tap(find.text('Unlock keyring'));
    await tester.pump();

    expect(desktopChannel.unlockCalls, 1);
    // Second tap while prompt is pending does not invoke a second unlock.
    await tester.tap(find.text('Unlock keyring'));
    await tester.pump();
    expect(desktopChannel.unlockCalls, 1);

    // Leaving the wizard before the prompt completes never starts deploying.
    await disposeWizardAndState(tester, state);
    pendingUnlock.complete(true);
    await tester.pump();
    expect(state.deployCalls, isEmpty);
  }, skip: !Platform.isLinux);
}
