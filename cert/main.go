package main

import (
	"fmt"
	"log"
	"os"
	"time"
)

const PATH = "/tmp/nodeman-cert-test"

func main() {
	if len(os.Args) != 2 {
		log.Fatalf("Usage: go run . [PATH TO YOUR DATA KEY]\n")
	}
	if err := os.MkdirAll(PATH, 0750); err != nil {
		panic(err)
	}
	s, err := NewStore(PATH, os.Args[1])
	if err != nil {
		panic(err)
	}
	for {
		time.Sleep(300 * time.Second)
		log.Println("Renewing...")
		if err := s.renew(); err != nil {
			fmt.Println("Error renewing:", err)
		} else {
			log.Println("Renewed without issue")
		}
	}
}
