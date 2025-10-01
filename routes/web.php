<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\PublicKeyLoader;

Route::get('/', function () {
    return view('welcome');
});

Route::get('/test', function () {
    return 'test';
});

// دریافت کلید عمومی کلاینت و ارسال Secret Key رمزگذاری شده
Route::post('/get-secret-key', function (Request $request) {
    $publicKeyPem = $request->input('public_key'); // کلید عمومی مرورگر

    // Secret Key تستی یا کوتاه (می‌تواند AES key هم باشد)
    $secretKey = env('DB_PASSWORD')  ;

    // بارگذاری کلید عمومی با phpseclib و تنظیم SHA-256 OAEP
    $publicKey = PublicKeyLoader::load($publicKeyPem)
                  ->withPadding(RSA::ENCRYPTION_OAEP)
                  ->withHash('sha256');

    // رمزگذاری Secret Key
    $encryptedKey = $publicKey->encrypt($secretKey);

    return response()->json([
        'encryptedKey' => base64_encode($encryptedKey)
    ]);
});
