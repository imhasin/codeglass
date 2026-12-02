package main

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
)

var db *sql.DB

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, err := exec.Command("sh", "-c", "ping -c 1 "+host).CombinedOutput()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Write(out)
}

func user(w http.ResponseWriter, r *http.Request) {
	id := r.FormValue("id")
	rows, _ := db.Query("SELECT name FROM users WHERE id = " + id)
	defer rows.Close()
	fmt.Fprintf(w, "<p>%s</p>", id)
}

func hash(s string) string {
	return fmt.Sprintf("%x", md5.Sum([]byte(s)))
}

func main() {
	http.DefaultTransport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	http.HandleFunc("/ping", ping)
	http.HandleFunc("/user", user)
	http.ListenAndServe(":8080", nil)
}
