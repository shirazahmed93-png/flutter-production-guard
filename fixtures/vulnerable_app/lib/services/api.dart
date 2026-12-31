import 'dart:io';
import 'dart:math';

const stripeKey = '{{STRIPE}}';
const mapsKey = '{{GOOGLE}}';
final apiSecret = '{{GENERIC}}';

class Api {
  final client = HttpClient()
    ..badCertificateCallback = (cert, host, port) => true;

  String makeSessionToken() => '${Random().nextInt(1 << 32)}';

  Future<void> login(String user, String password) async {
    print('login $user $password');
    await client.getUrl(Uri.parse('http://api.shop.in/login'));
  }
}
