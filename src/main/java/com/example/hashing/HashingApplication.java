package com.example.hashing;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

public class HashingApplication {

    public static void main(String[] args) {

        String password = "utn_2026";

        System.out.println("===== TAREA A - Comparación de algoritmos =====\n");

        System.out.println("1) MD5");
        String md5Hash1 = hashMd5(password);
        String md5Hash2 = hashMd5(password);

        System.out.println("Hash 1: " + md5Hash1);
        System.out.println("Hash 2: " + md5Hash2);
        System.out.println("¿Son iguales? " + md5Hash1.equals(md5Hash2));
        System.out.println("Longitud: " + md5Hash1.length() + "\n");

        System.out.println("2) BCrypt");
        runBcrypt(password, 4);
        runBcrypt(password, 10);
        runBcrypt(password, 15);

        System.out.println("\n3) Argon2");
        Argon2PasswordEncoder argon2 = new Argon2PasswordEncoder(16, 32, 1, 4096, 3);
        String argon2Hash = argon2.encode(password);
        System.out.println("Hash: " + argon2Hash);

        System.out.println("\n===== TAREA B - Salt y Pepper =====");

        String salt = generateSalt(16);
        String pepper = "MI_PEPPER_2026";

        String combinado = password + salt + pepper;
        String hashFinal = hashMd5(combinado);

        System.out.println("Password: " + password);
        System.out.println("Salt: " + salt);
        System.out.println("Pepper: " + pepper);
        System.out.println("Hash final: " + hashFinal);

        System.out.println("\nSimulación DB:");
        System.out.println("user=alumno1 | hash=" + hashFinal + " | salt=" + salt);
    }

    private static String hashMd5(String text) {
        try {
            MessageDigest digest = MessageDigest.getInstance("MD5");
            byte[] bytes = digest.digest(text.getBytes(StandardCharsets.UTF_8));

            StringBuilder hex = new StringBuilder();
            for (byte b : bytes) {
                hex.append(String.format("%02x", b));
            }

            return hex.toString();

        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static void runBcrypt(String password, int strength) {
        BCryptPasswordEncoder bcrypt = new BCryptPasswordEncoder(strength);

        long start = System.currentTimeMillis();
        String hash = bcrypt.encode(password);
        long end = System.currentTimeMillis();

        System.out.println("Fuerza " + strength + ":");
        System.out.println("Hash: " + hash);
        System.out.println("Tiempo: " + (end - start) + " ms\n");
    }

    private static String generateSalt(int size) {
        byte[] salt = new byte[size];
        new SecureRandom().nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt);
    }
}