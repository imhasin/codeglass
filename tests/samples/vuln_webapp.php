<?php
// small vulnerable PHP page, common vulnerable patterns
require_once("config.inc.php");

$conn = new mysqli("localhost", "web", "hunter2", "app");

function render($tpl) {
    include("templates/" . $tpl . ".php");
}

$page = $_GET['page'] ?? 'home';
include($page . ".php");

$id = $_GET['id'];
$res = $conn->query("SELECT * FROM users WHERE id = " . $id);

$cmd = $_POST['host'];
system("ping -c1 " . $cmd);

if (strcmp($_POST['password'], $admin_pw) == 0) {
    $_SESSION['admin'] = true;
}

$data = unserialize($_COOKIE['prefs']);

$target = DIRECTORY . basename($_FILES['f']['name']);
move_uploaded_file($_FILES['f']['tmp_name'], $target);

echo "<h1>Welcome " . $_GET['name'] . "</h1>";

$doc = new SimpleXMLElement($_POST['xml'], LIBXML_NOENT);
