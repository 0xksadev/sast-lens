<?php
// Deliberately vulnerable PHP fixture for sast-lens tests. Do not use.

function run($input) {
    system("ping -c 1 " . $input);
}

function load($payload) {
    return unserialize($payload);
}

function find($conn) {
    return mysqli_query($conn, "SELECT * FROM users WHERE id = " . $_GET['id']);
}

echo $_GET['name'];

include $_GET['page'];
