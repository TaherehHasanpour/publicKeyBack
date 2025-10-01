<?php

return [

    'paths' => ['api/*', 'get-secret-key'],

    'allowed_methods' => ['*'],

    'allowed_origins' => [
        'http://localhost:3020',
    ],

    'allowed_origins_patterns' => [],

    'allowed_headers' => ['*'],

    'exposed_headers' => [],

    'max_age' => 0,

    'supports_credentials' => false,

];
