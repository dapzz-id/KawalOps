import 'dart:async';
import 'package:firebase_core/firebase_core.dart';
import 'package:firebase_messaging/firebase_messaging.dart';
import '../models/api_models.dart';

@pragma('vm:entry-point')
Future<void> kawalopsFirebaseBackgroundHandler(RemoteMessage message) async {
  if (Firebase.apps.isEmpty) {
    try {
      await Firebase.initializeApp();
    } catch (_) {
      // Missing google-services.json in local unsigned test builds is handled cleanly.
    }
  }
}

/// Abstract gateway isolating Firebase Cloud Messaging so unit/widget tests
/// run deterministically without live Firebase credentials.
abstract class PushNotificationGateway {
  bool get isConfigured;
  Future<String?> initializeAndObtainToken();
  Stream<String> get onTokenRefresh;
  Stream<PushDeepLink> get onForegroundAlert;
  Stream<PushDeepLink> get onNotificationOpened;
  Future<PushDeepLink?> getInitialDeepLink();
  void dispose();
}

class FirebasePushGateway implements PushNotificationGateway {
  bool _ready = false;
  final _tokenRefreshController = StreamController<String>.broadcast();
  final _foregroundAlertController =
      StreamController<PushDeepLink>.broadcast();
  final _openedController = StreamController<PushDeepLink>.broadcast();
  StreamSubscription<String>? _tokenSub;
  StreamSubscription<RemoteMessage>? _msgSub;
  StreamSubscription<RemoteMessage>? _openSub;

  @override
  bool get isConfigured => _ready;

  @override
  Future<String?> initializeAndObtainToken() async {
    try {
      if (Firebase.apps.isEmpty) {
        await Firebase.initializeApp();
      }
      _ready = true;
      FirebaseMessaging.onBackgroundMessage(kawalopsFirebaseBackgroundHandler);
      final messaging = FirebaseMessaging.instance;
      await messaging.requestPermission(
        alert: true,
        badge: true,
        sound: true,
      );

      _tokenSub ??= messaging.onRegistered.listen(
        _tokenRefreshController.add,
      );
      _msgSub ??= FirebaseMessaging.onMessage.listen((msg) {
        final link = PushDeepLink.fromNotificationData(
          msg.data,
          title: msg.notification?.title,
          body: msg.notification?.body,
        );
        if (link != null) {
          _foregroundAlertController.add(link);
        }
      });
      _openSub ??= FirebaseMessaging.onMessageOpenedApp.listen((msg) {
        final link = PushDeepLink.fromNotificationData(
          msg.data,
          title: msg.notification?.title,
          body: msg.notification?.body,
        );
        if (link != null) {
          _openedController.add(link);
        }
      });

      final tokenFuture = messaging.onRegistered.first.timeout(
        const Duration(seconds: 5),
      );
      await messaging.register();
      return await tokenFuture.catchError((_) => '');
    } catch (_) {
      _ready = false;
      return null;
    }
  }

  @override
  Stream<String> get onTokenRefresh => _tokenRefreshController.stream;

  @override
  Stream<PushDeepLink> get onForegroundAlert =>
      _foregroundAlertController.stream;

  @override
  Stream<PushDeepLink> get onNotificationOpened => _openedController.stream;

  @override
  Future<PushDeepLink?> getInitialDeepLink() async {
    if (!_ready) return null;
    try {
      final msg = await FirebaseMessaging.instance.getInitialMessage();
      if (msg == null) return null;
      return PushDeepLink.fromNotificationData(
        msg.data,
        title: msg.notification?.title,
        body: msg.notification?.body,
      );
    } catch (_) {
      return null;
    }
  }

  @override
  void dispose() {
    _tokenSub?.cancel();
    _msgSub?.cancel();
    _openSub?.cancel();
    _tokenRefreshController.close();
    _foregroundAlertController.close();
    _openedController.close();
  }
}
